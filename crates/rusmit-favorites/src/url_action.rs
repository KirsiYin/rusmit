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

pub fn redact_url_credentials(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let rest_start = if let Some(scheme_end) = raw.find("://") {
        let auth_start = scheme_end + 3;
        out.push_str(&raw[..auth_start]);
        let after_scheme = &raw[auth_start..];
        let auth_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if let Some(colon_pos) = userinfo.find(':') {
                out.push_str(&userinfo[..colon_pos + 1]);
                out.push_str("[REDACTED]");
            } else {
                out.push_str(userinfo);
            }
            out.push_str(&authority[at_pos..]);
        } else {
            out.push_str(authority);
        }
        auth_start + auth_end
    } else {
        0
    };

    let tail = &raw[rest_start..];
    if let Some(q_pos) = tail.find('?') {
        out.push_str(&tail[..q_pos + 1]);
        let after_q = &tail[q_pos + 1..];
        let (query, frag) = match after_q.find('#') {
            Some(h) => (&after_q[..h], &after_q[h..]),
            None => (after_q, ""),
        };
        let mut first = true;
        for pair in query.split('&') {
            if !first {
                out.push('&');
            }
            first = false;
            if let Some((k, _v)) = pair.split_once('=') {
                let lower = k.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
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
                ) {
                    out.push_str(k);
                    out.push_str("=[REDACTED]");
                } else {
                    out.push_str(pair);
                }
            } else {
                out.push_str(pair);
            }
        }
        out.push_str(frag);
    } else {
        out.push_str(tail);
    }
    out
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
            "ftp" | "sftp" | "ftps" | "ftp+tls" => {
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
                    .ok_or_else(|| {
                        RusmitError::configuration_invalid("URL must include a non-empty host")
                    })?
                    .to_string();
                let port = parsed.port().unwrap_or_else(|| protocol.default_port());
                let username = if parsed.username().is_empty() {
                    None
                } else {
                    Some(parsed.username().to_string())
                };
                let path = if parsed.path().is_empty() {
                    "/".to_string()
                } else {
                    parsed.path().to_string()
                };
                Ok(Self {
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
            "x-rusmit-action" => {
                let action_name = parsed
                    .host_str()
                    .map(|s| s.to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RusmitError::configuration_invalid(
                            "x-rusmit-action URL requires an action host/verb",
                        )
                    })?;

                let mut protocol = ProtocolKind::Sftp;
                let mut host = String::new();
                let mut port_override = None;
                let mut username = None;
                let mut path = "/".to_string();

                for (k, v) in parsed.query_pairs() {
                    match k.as_ref() {
                        "protocol" => {
                            protocol = match v.to_ascii_lowercase().as_str() {
                                "ftp" => ProtocolKind::Ftp,
                                "ftps" => ProtocolKind::FtpImplicitTls,
                                "ftp+tls" => ProtocolKind::FtpExplicitTls,
                                "sftp" => ProtocolKind::Sftp,
                                "webdav" => ProtocolKind::WebDav,
                                "webdavs" | "https" => ProtocolKind::WebDavHttps,
                                "s3" => ProtocolKind::S3,
                                _ => {
                                    return Err(RusmitError::configuration_invalid(format!(
                                        "unsupported protocol parameter '{v}' in action URL"
                                    )));
                                }
                            };
                        }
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

                Ok(Self {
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

    #[test]
    fn parses_ftp_sftp_ftps_and_action_urls() {
        let sftp = RusmitUrlAction::parse("sftp://alice@example.com:2222/var/www").expect("sftp");
        assert_eq!(sftp.protocol, ProtocolKind::Sftp);
        assert_eq!(sftp.host, "example.com");
        assert_eq!(sftp.port, 2222);
        assert_eq!(sftp.username.as_deref(), Some("alice"));
        assert_eq!(sftp.path, "/var/www");

        let ftp = RusmitUrlAction::parse("ftp://files.example.org/pub").expect("ftp");
        assert_eq!(ftp.protocol, ProtocolKind::Ftp);
        assert_eq!(ftp.port, 21);

        let ftps = RusmitUrlAction::parse("ftps://secure.example.org/").expect("ftps");
        assert_eq!(ftps.protocol, ProtocolKind::FtpImplicitTls);
        assert_eq!(ftps.port, 990);

        let ftpe = RusmitUrlAction::parse("ftp+tls://explicit.example.org/").expect("ftp+tls");
        assert_eq!(ftpe.protocol, ProtocolKind::FtpExplicitTls);
        assert_eq!(ftpe.port, 21);

        let action = RusmitUrlAction::parse(
            "x-rusmit-action://connect?protocol=sftp&host=127.0.0.1&port=2222&user=testuser&path=/upload",
        )
        .expect("action url");
        assert_eq!(action.action, UrlActionKind::Action);
        assert_eq!(action.action_name.as_deref(), Some("connect"));
        assert_eq!(action.port, 2222);
    }

    #[test]
    fn rejects_malformed_and_excluded_reg_urls() {
        let malformed = RusmitUrlAction::parse("not a valid url").expect_err("malformed fails");
        assert_eq!(malformed.kind, ErrorKind::ConfigurationInvalid);

        let missing_host =
            RusmitUrlAction::parse("sftp:///no-host").expect_err("missing host fails");
        assert_eq!(missing_host.kind, ErrorKind::ConfigurationInvalid);

        let reg_url = "x-rusmit-reg://activate?key=123";
        let excluded = RusmitUrlAction::parse(reg_url).expect_err("reg scheme excluded");
        assert_eq!(excluded.kind, ErrorKind::UnsupportedOperation);
    }

    #[test]
    fn rejects_malformed_urls_without_leaking_embedded_secrets() {
        let err = RusmitUrlAction::parse("sftp://alice:SuperSecret123@:2222")
            .expect_err("empty host with embedded password must fail");
        assert_eq!(err.kind, ErrorKind::ConfigurationInvalid);
        assert!(
            !err.message.contains("SuperSecret123"),
            "error message leaked embedded password: {}",
            err.message
        );
        assert!(
            err.message.contains("sftp://alice:[REDACTED]@:2222"),
            "unexpected redacted URL shape: {}",
            err.message
        );

        let query_err = RusmitUrlAction::parse(
            "x-rusmit-action://connect?host=127.0.0.1&password=QuerySecret99&token=TokAbc&port=bad",
        );
        // Valid URL syntax here; invalid port branch does not echo query, so also test malformed URL with query secret:
        assert!(query_err.is_err());
        let bad_with_query = RusmitUrlAction::parse(
            "sftp://bob:PassWith@Sign@:2222/path?password=QuerySecret99&token=TokAbc&user=bob",
        )
        .expect_err("malformed URL with query secret must fail");
        assert_eq!(bad_with_query.kind, ErrorKind::ConfigurationInvalid);
        assert!(!bad_with_query.message.contains("PassWith@Sign"));
        assert!(!bad_with_query.message.contains("QuerySecret99"));
        assert!(!bad_with_query.message.contains("TokAbc"));
        assert!(bad_with_query.message.contains("password=[REDACTED]"));
        assert!(bad_with_query.message.contains("token=[REDACTED]"));
    }
}
