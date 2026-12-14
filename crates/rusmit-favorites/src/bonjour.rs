use async_trait::async_trait;
use mdns_sd::{ServiceDaemon, ServiceEvent};
use rusmit_core::{CancellationToken, RusmitError, RusmitResult};
use rusmit_protocols::ProtocolKind;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::Duration;
use tokio::time::Instant;

pub const DEFAULT_BONJOUR_SERVICE_TYPES: [&str; 5] = [
    "_sftp-ssh._tcp.local.",
    "_ftp._tcp.local.",
    "_ftps._tcp.local.",
    "_webdav._tcp.local.",
    "_webdavs._tcp.local.",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BonjourServiceRecord {
    pub instance_name: String,
    pub service_type: String,
    pub host: String,
    pub port: u16,
}

pub fn normalize_bonjour_service_type(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.ends_with(".local") {
        format!("{trimmed}.")
    } else if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}.local.")
    }
}

pub fn strip_local_domain(service_type: &str) -> &str {
    let trimmed = service_type.trim().trim_end_matches('.');
    trimmed.strip_suffix(".local").unwrap_or(trimmed)
}

impl BonjourServiceRecord {
    pub fn to_protocol_kind(&self) -> RusmitResult<ProtocolKind> {
        let svc = strip_local_domain(&self.service_type);
        match svc {
            "_sftp-ssh._tcp" => Ok(ProtocolKind::Sftp),
            "_ftp._tcp" => Ok(ProtocolKind::Ftp),
            "_ftps._tcp" => Ok(ProtocolKind::FtpExplicitTls),
            "_webdav._tcp" => Ok(ProtocolKind::WebDav),
            "_webdavs._tcp" => Ok(ProtocolKind::WebDavHttps),
            other => Err(RusmitError::unsupported(format!(
                "unsupported Bonjour service type '{other}'"
            ))),
        }
    }
}

#[async_trait]
pub trait BonjourDiscovery: Send + Sync {
    async fn discover(
        &self,
        service_types: &[&str],
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<BonjourServiceRecord>>;
}

/// Deterministic in-memory Bonjour discovery for isolated non-interactive tests.
#[derive(Debug, Clone, Default)]
pub struct MockBonjourDiscovery {
    records: Vec<BonjourServiceRecord>,
}

impl MockBonjourDiscovery {
    pub fn new(records: Vec<BonjourServiceRecord>) -> Self {
        Self { records }
    }

    pub fn with_default_fixtures() -> Self {
        Self::new(vec![
            BonjourServiceRecord {
                instance_name: "Studio NAS".to_string(),
                service_type: "_sftp-ssh._tcp".to_string(),
                host: "nas.local".to_string(),
                port: 22,
            },
            BonjourServiceRecord {
                instance_name: "Archive FTP".to_string(),
                service_type: "_ftp._tcp".to_string(),
                host: "archive.local".to_string(),
                port: 21,
            },
            BonjourServiceRecord {
                instance_name: "Docs WebDAV".to_string(),
                service_type: "_webdavs._tcp".to_string(),
                host: "docs.local".to_string(),
                port: 443,
            },
        ])
    }
}

#[async_trait]
impl BonjourDiscovery for MockBonjourDiscovery {
    async fn discover(
        &self,
        service_types: &[&str],
        _timeout: Duration,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<BonjourServiceRecord>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("Bonjour discovery cancelled"));
        }
        if service_types.is_empty() {
            return Ok(self.records.clone());
        }
        let wanted: HashSet<String> = service_types
            .iter()
            .map(|s| strip_local_domain(s).to_ascii_lowercase())
            .collect();
        let filtered = self
            .records
            .iter()
            .filter(|rec| {
                wanted.contains(&strip_local_domain(&rec.service_type).to_ascii_lowercase())
            })
            .cloned()
            .collect();
        Ok(filtered)
    }
}

/// Live mDNS-SD Bonjour discovery backed by `mdns-sd`.
///
/// Automated tests must use `MockBonjourDiscovery` to avoid macOS Local Network privacy prompts.
#[derive(Debug, Default, Clone, Copy)]
pub struct MdnsBonjourDiscovery;

impl MdnsBonjourDiscovery {
    pub fn new() -> Self {
        Self
    }

    fn extract_instance_name(fullname: &str, service_type: &str) -> String {
        let trimmed = fullname.trim_end_matches('.');
        let svc_trimmed = service_type.trim_end_matches('.');
        if let Some(prefix) = trimmed.strip_suffix(svc_trimmed) {
            let clean = prefix.trim_end_matches('.');
            if !clean.is_empty() {
                return clean.to_string();
            }
        }
        trimmed.split('.').next().unwrap_or(trimmed).to_string()
    }
}

#[async_trait]
impl BonjourDiscovery for MdnsBonjourDiscovery {
    async fn discover(
        &self,
        service_types: &[&str],
        timeout: Duration,
        cancel: &CancellationToken,
    ) -> RusmitResult<Vec<BonjourServiceRecord>> {
        if cancel.is_cancelled() {
            return Err(RusmitError::cancelled("Bonjour discovery cancelled"));
        }

        let types: Vec<String> = if service_types.is_empty() {
            DEFAULT_BONJOUR_SERVICE_TYPES
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            service_types
                .iter()
                .map(|s| normalize_bonjour_service_type(s))
                .filter(|s| !s.is_empty())
                .collect()
        };

        if types.is_empty() {
            return Ok(Vec::new());
        }

        let daemon = ServiceDaemon::new().map_err(|e| {
            RusmitError::network_io(format!("failed to start mDNS discovery daemon: {e}"))
        })?;

        let mut receivers = Vec::with_capacity(types.len());
        for ty in &types {
            match daemon.browse(ty) {
                Ok(rx) => receivers.push((ty.clone(), rx)),
                Err(e) => {
                    let _ = daemon.shutdown();
                    return Err(RusmitError::configuration_invalid(format!(
                        "invalid Bonjour service type '{ty}': {e}"
                    )));
                }
            }
        }

        let deadline = Instant::now() + timeout;
        let mut discovered = Vec::new();
        let mut seen: HashSet<(String, String, String, u16)> = HashSet::new();
        let mut cancelled = false;

        loop {
            if cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }

            let mut drained_any = false;
            for (svc_type, rx) in &receivers {
                while let Ok(event) = rx.try_recv() {
                    drained_any = true;
                    if let ServiceEvent::ServiceResolved(info) = event {
                        let raw_host = info.get_hostname().trim_end_matches('.').to_string();
                        let host = if raw_host.is_empty() {
                            info.get_addresses()
                                .iter()
                                .next()
                                .map(|ip| ip.to_string())
                                .unwrap_or_default()
                        } else {
                            raw_host
                        };
                        if host.is_empty() {
                            continue;
                        }
                        let instance_name =
                            Self::extract_instance_name(info.get_fullname(), info.get_type());
                        let short_type = strip_local_domain(svc_type).to_string();
                        let port = info.get_port();
                        let key = (
                            instance_name.clone(),
                            short_type.clone(),
                            host.clone(),
                            port,
                        );
                        if seen.insert(key) {
                            discovered.push(BonjourServiceRecord {
                                instance_name,
                                service_type: short_type,
                                host,
                                port,
                            });
                        }
                    }
                }
            }

            let step = if drained_any {
                Duration::from_millis(10)
            } else {
                Duration::from_millis(25)
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let sleep_dur = step.min(remaining);

            tokio::select! {
                _ = cancel.cancelled() => {
                    cancelled = true;
                    break;
                }
                _ = tokio::time::sleep(sleep_dur) => {}
            }
        }

        for (ty, _) in &receivers {
            let _ = daemon.stop_browse(ty);
        }
        let _ = daemon.shutdown();

        if cancelled {
            Err(RusmitError::cancelled("Bonjour discovery cancelled"))
        } else {
            Ok(discovered)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;

    #[test]
    fn bonjour_service_maps_protocol_kind() {
        let sftp = BonjourServiceRecord {
            instance_name: "NAS".to_string(),
            service_type: "_sftp-ssh._tcp.".to_string(),
            host: "nas.local".to_string(),
            port: 22,
        };
        assert_eq!(sftp.to_protocol_kind().expect("sftp"), ProtocolKind::Sftp);

        let ftp = BonjourServiceRecord {
            service_type: "_ftp._tcp".to_string(),
            ..sftp.clone()
        };
        assert_eq!(ftp.to_protocol_kind().expect("ftp"), ProtocolKind::Ftp);

        let dav = BonjourServiceRecord {
            service_type: "_webdav._tcp".to_string(),
            ..sftp.clone()
        };
        assert_eq!(
            dav.to_protocol_kind().expect("webdav"),
            ProtocolKind::WebDav
        );

        let local_qualified = BonjourServiceRecord {
            service_type: "_webdavs._tcp.local.".to_string(),
            ..sftp
        };
        assert_eq!(
            local_qualified.to_protocol_kind().expect("webdavs"),
            ProtocolKind::WebDavHttps
        );
    }

    #[test]
    fn service_type_normalization_and_instance_extraction() {
        assert_eq!(
            normalize_bonjour_service_type("_sftp-ssh._tcp"),
            "_sftp-ssh._tcp.local."
        );
        assert_eq!(
            normalize_bonjour_service_type("_ftp._tcp."),
            "_ftp._tcp.local."
        );
        assert_eq!(
            normalize_bonjour_service_type("_webdav._tcp.local."),
            "_webdav._tcp.local."
        );
        assert_eq!(
            MdnsBonjourDiscovery::extract_instance_name(
                "Studio NAS._sftp-ssh._tcp.local.",
                "_sftp-ssh._tcp.local."
            ),
            "Studio NAS"
        );
    }

    #[tokio::test]
    async fn mock_bonjour_discovery_filters_and_honors_cancellation() {
        let mock = MockBonjourDiscovery::with_default_fixtures();
        let cancel = CancellationToken::new();

        let all = mock
            .discover(&[], Duration::from_millis(50), &cancel)
            .await
            .expect("discover all");
        assert_eq!(all.len(), 3);

        let sftp_only = mock
            .discover(
                &["_sftp-ssh._tcp.local."],
                Duration::from_millis(50),
                &cancel,
            )
            .await
            .expect("discover sftp");
        assert_eq!(sftp_only.len(), 1);
        assert_eq!(
            sftp_only[0].to_protocol_kind().expect("sftp"),
            ProtocolKind::Sftp
        );

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let err = mock
            .discover(&[], Duration::from_millis(50), &cancelled)
            .await
            .expect_err("cancelled discovery fails");
        assert_eq!(err.kind, ErrorKind::Cancelled);
    }
}
