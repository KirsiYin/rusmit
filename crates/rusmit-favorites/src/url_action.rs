use rusmit_core::{RusmitError, RusmitResult};
use rusmit_protocols::ProtocolKind;
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrlActionKind {
    Connect,
    Action,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RusmitUrlAction {
    pub action: UrlActionKind,
    pub scheme: String,
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub path: String,
    pub action_name: Option<String>,
}

fn redact_url_authority(authority: &str, out: &mut String) {
    let Some(at_pos) = authority.rfind('@') else {
        out.push_str(authority);
        return;
    };
    let userinfo = &authority[..at_pos];
    if let Some(colon_pos) = userinfo.find(':') {
        out.push_str(&userinfo[..colon_pos + 1]);
        out.push_str("[REDACTED]");
    } else {
        out.push_str(userinfo);
    }
    out.push_str(&authority[at_pos..]);
}

fn is_sensitive_query_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "password"
            | "passwd"
            | "pass"
            | "secret"
            | "client_secret"
            | "token"
            | "access_token"
            | "refresh_token"
            | "api_key"
            | "apikey"
            | "x-amz-security-token"
    )
}

fn redact_url_query(query: &str, out: &mut String) {
    for (idx, pair) in query.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        match pair.split_once('=') {
            Some((k, _)) if is_sensitive_query_key(k) => {
                out.push_str(k);
                out.push_str("=[REDACTED]");
            }
            _ => out.push_str(pair),
        }
    }
}

pub fn redact_url_credentials(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let rest_start = if let Some(scheme_end) = raw.find("://") {
        let auth_start = scheme_end + 3;
        out.push_str(&raw[..auth_start]);
        let after_scheme = &raw[auth_start..];
        let auth_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        redact_url_authority(&after_scheme[..auth_end], &mut out);
        auth_start + auth_end
    } else {
        0
    };

    let tail = &raw[rest_start..];
    let Some(q_pos) = tail.find('?') else {
        out.push_str(tail);
        return out;
    };
    out.push_str(&tail[..q_pos + 1]);
    let after_q = &tail[q_pos + 1..];
    let (query, frag) = match after_q.find('#') {
        Some(h) => (&after_q[..h], &after_q[h..]),
        None => (after_q, ""),
    };
    redact_url_query(query, &mut out);
    out.push_str(frag);
    out
}

fn parse_action_protocol_param(val: &str) -> RusmitResult<ProtocolKind> {
    match val.to_ascii_lowercase().as_str() {
        "ftp" => Ok(ProtocolKind::Ftp),
        "ftps" => Ok(ProtocolKind::FtpImplicitTls),
        "ftp+tls" => Ok(ProtocolKind::FtpExplicitTls),
        "sftp" => Ok(ProtocolKind::Sftp),
        "webdav" => Ok(ProtocolKind::WebDav),
        "webdavs" | "https" => Ok(ProtocolKind::WebDavHttps),
        "s3" => Ok(ProtocolKind::S3),
        _ => Err(RusmitError::configuration_invalid(format!(
            "unsupported protocol parameter '{val}' in action URL"
        ))),
    }
}

fn parse_direct_connect_url(parsed: &Url, scheme: String) -> RusmitResult<RusmitUrlAction> {
    let protocol = match scheme.as_str() {
        "ftp" => ProtocolKind::Ftp,
        "sftp" => ProtocolKind::Sftp,
        "ftps" => ProtocolKind::FtpImplicitTls,
        "ftp+tls" => ProtocolKind::FtpExplicitTls,
        _ => unreachable!(),
    };
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| RusmitError::configuration_invalid("URL must include a non-empty host"))?
        .to_string();
    let port = parsed.port().unwrap_or_else(|| protocol.default_port());
    let username = (!parsed.username().is_empty()).then(|| parsed.username().to_string());
    let path = if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    Ok(RusmitUrlAction {
        action: UrlActionKind::Connect,
        scheme,
        protocol,
        host,
        port,
        username,
        path,
        action_name: None,
    })
}

fn parse_custom_action_url(parsed: &Url, scheme: String) -> RusmitResult<RusmitUrlAction> {
    let action_name = parsed
        .host_str()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            RusmitError::configuration_invalid("x-rusmit-action URL requires an action host/verb")
        })?;

    let mut protocol = ProtocolKind::Sftp;
    let mut host = String::new();
    let mut port_override = None;
    let mut username = None;
    let mut path = "/".to_string();

    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "protocol" => protocol = parse_action_protocol_param(&v)?,
            "host" | "server" => host = v.into_owned(),
            "port" => {
                port_override = Some(v.parse::<u16>().map_err(|_| {
                    RusmitError::configuration_invalid("invalid port in action URL")
                })?);
            }
            "user" | "username" => username = Some(v.into_owned()),
            "path" => path = v.into_owned(),
            _ => {}
        }
    }

    if host.trim().is_empty() {
        return Err(RusmitError::configuration_invalid(
            "x-rusmit-action URL requires host query parameter",
        ));
    }

    Ok(RusmitUrlAction {
        action: UrlActionKind::Action,
        scheme,
        protocol,
        host,
        port: port_override.unwrap_or_else(|| protocol.default_port()),
        username,
        path,
        action_name: Some(action_name),
    })
}

impl RusmitUrlAction {
    pub fn parse(raw: &str) -> RusmitResult<Self> {
        let trimmed = raw.trim();
        let parsed = Url::parse(trimmed).map_err(|e| {
            let safe_url = redact_url_credentials(trimmed);
            RusmitError::configuration_invalid(format!("invalid URL '{safe_url}': {e}"))
        })?;

        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme == "x-rusmit-reg" {
            return Err(RusmitError::unsupported(
                "registration URL schemes are excluded in Rusmit",
            ));
        }

        match scheme.as_str() {
            "ftp" | "sftp" | "ftps" | "ftp+tls" => parse_direct_connect_url(&parsed, scheme),
            "x-rusmit-action" => parse_custom_action_url(&parsed, scheme),
            other => Err(RusmitError::configuration_invalid(format!(
                "unsupported URL scheme '{other}'"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;

    struct UrlCase<'a> {
        raw: &'a str,
        kind: UrlActionKind,
        proto: ProtocolKind,
        host: &'a str,
        port: u16,
        user: Option<&'a str>,
        path: &'a str,
        act: Option<&'a str>,
    }

    #[test]
    fn url_parsing_protocols_percent_encoding_port_defaults_and_schemes_matrix() {
        use ProtocolKind::*;
        use UrlActionKind::*;
        let valid_cases = [
            UrlCase {
                raw: "sftp://test-user@example.com:2222/var/my%20site",
                kind: Connect,
                proto: Sftp,
                host: "example.com",
                port: 2222,
                user: Some("test-user"),
                path: "/var/my%20site",
                act: None,
            },
            UrlCase {
                raw: "ftp://files.example.org/pub",
                kind: Connect,
                proto: Ftp,
                host: "files.example.org",
                port: 21,
                user: None,
                path: "/pub",
                act: None,
            },
            UrlCase {
                raw: "ftps://secure.example.org",
                kind: Connect,
                proto: FtpImplicitTls,
                host: "secure.example.org",
                port: 990,
                user: None,
                path: "/",
                act: None,
            },
            UrlCase {
                raw: "ftp+tls://explicit.example.org/",
                kind: Connect,
                proto: FtpExplicitTls,
                host: "explicit.example.org",
                port: 21,
                user: None,
                path: "/",
                act: None,
            },
            UrlCase {
                raw: "x-rusmit-action://connect?protocol=s3&server=s3.example.test&username=test-user&path=%2Fbucket%2Fdir%20a",
                kind: Action,
                proto: S3,
                host: "s3.example.test",
                port: 443,
                user: Some("test-user"),
                path: "/bucket/dir a",
                act: Some("connect"),
            },
            UrlCase {
                raw: "x-rusmit-action://open?protocol=webdavs&host=dav.example.test&port=8443&user=bob&path=/docs",
                kind: Action,
                proto: WebDavHttps,
                host: "dav.example.test",
                port: 8443,
                user: Some("bob"),
                path: "/docs",
                act: Some("open"),
            },
            UrlCase {
                raw: "x-rusmit-action://mount?protocol=webdav&host=lan.local",
                kind: Action,
                proto: WebDav,
                host: "lan.local",
                port: 80,
                user: None,
                path: "/",
                act: Some("mount"),
            },
        ];

        let mut checked = 0usize;
        for c in &valid_cases {
            let got = RusmitUrlAction::parse(c.raw).expect("valid URL");
            assert_eq!(
                (&got.action, got.protocol, got.host.as_str(), got.port),
                (&c.kind, c.proto, c.host, c.port)
            );
            assert_eq!(
                (
                    got.username.as_deref(),
                    got.path.as_str(),
                    got.action_name.as_deref()
                ),
                (c.user, c.path, c.act)
            );
            checked += 1;
        }
        assert_eq!(checked, valid_cases.len());

        let error_cases = [
            (
                "x-rusmit-reg://activate?key=123",
                ErrorKind::UnsupportedOperation,
            ),
            (
                "rusmit://open?host=example.com",
                ErrorKind::ConfigurationInvalid,
            ),
            ("s3://bucket/key", ErrorKind::ConfigurationInvalid),
            (
                "webdavs://dav.example.com/share",
                ErrorKind::ConfigurationInvalid,
            ),
            ("http://example.com/", ErrorKind::ConfigurationInvalid),
            ("not a valid url", ErrorKind::ConfigurationInvalid),
            ("sftp:///no-host", ErrorKind::ConfigurationInvalid),
            (
                "x-rusmit-action:///no-verb?host=h",
                ErrorKind::ConfigurationInvalid,
            ),
            (
                "x-rusmit-action://connect?protocol=sftp",
                ErrorKind::ConfigurationInvalid,
            ),
            (
                "x-rusmit-action://connect?protocol=gopher&host=h",
                ErrorKind::ConfigurationInvalid,
            ),
            (
                "x-rusmit-action://connect?host=h&port=99999",
                ErrorKind::ConfigurationInvalid,
            ),
        ];
        for (bad, exp_kind) in &error_cases {
            assert_eq!(RusmitUrlAction::parse(bad).unwrap_err().kind, *exp_kind);
        }
    }

    #[test]
    fn redact_url_credentials_userinfo_query_fragments_and_error_safety_matrix() {
        let redact_cases = [
            (
                "plain-non-url?password=s1&keep=1#frag",
                "plain-non-url?password=[REDACTED]&keep=1#frag",
            ),
            (
                "sftp://test-user@host:22/dir",
                "sftp://test-user@host:22/dir",
            ),
            (
                "sftp://test-user:P@ss:123@host:22/p?token=t1&access_token=t2&refresh_token=t3&api_key=k1&apikey=k2&X-Amz-Security-Token=st&flag#sec",
                "sftp://test-user:[REDACTED]@host:22/p?token=[REDACTED]&access_token=[REDACTED]&refresh_token=[REDACTED]&api_key=[REDACTED]&apikey=[REDACTED]&X-Amz-Security-Token=[REDACTED]&flag#sec",
            ),
            (
                "https://h/cb?passwd=a&pass=b&secret=c&client_secret=d&ok=yes",
                "https://h/cb?passwd=[REDACTED]&pass=[REDACTED]&secret=[REDACTED]&client_secret=[REDACTED]&ok=yes",
            ),
        ];
        let mut checked = 0usize;
        for (raw, expected) in &redact_cases {
            assert_eq!(redact_url_credentials(raw), *expected);
            checked += 1;
        }
        assert_eq!(checked, redact_cases.len());

        let err = RusmitUrlAction::parse(
            "sftp://bob:PassWith@Sign@:2222/path?password=QuerySecret99&token=TokAbc&user=bob",
        )
        .expect_err("malformed URL with embedded secrets must fail");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
        assert!(!err.message.contains("PassWith@Sign"));
        assert!(!err.message.contains("QuerySecret99"));
        assert!(!err.message.contains("TokAbc"));
        assert!(err.message.contains("sftp://bob:[REDACTED]@:2222"));
        assert!(err.message.contains("password=[REDACTED]"));
        assert!(err.message.contains("token=[REDACTED]"));
    }
}
