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

    fn resolve_service_types(service_types: &[&str]) -> Vec<String> {
        if service_types.is_empty() {
            return DEFAULT_BONJOUR_SERVICE_TYPES
                .iter()
                .map(|s| (*s).to_string())
                .collect();
        }
        service_types
            .iter()
            .map(|s| normalize_bonjour_service_type(s))
            .filter(|s| !s.is_empty())
            .collect()
    }

    fn record_from_resolved_info(
        svc_type: &str,
        info: &mdns_sd::ServiceInfo,
    ) -> Option<BonjourServiceRecord> {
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
            return None;
        }
        Some(BonjourServiceRecord {
            instance_name: Self::extract_instance_name(info.get_fullname(), info.get_type()),
            service_type: strip_local_domain(svc_type).to_string(),
            host,
            port: info.get_port(),
        })
    }

    fn insert_unique_record(
        rec: BonjourServiceRecord,
        seen: &mut HashSet<(String, String, String, u16)>,
        discovered: &mut Vec<BonjourServiceRecord>,
    ) {
        let key = (
            rec.instance_name.clone(),
            rec.service_type.clone(),
            rec.host.clone(),
            rec.port,
        );
        if seen.insert(key) {
            discovered.push(rec);
        }
    }

    fn drain_mdns_receivers(
        receivers: &[(String, mdns_sd::Receiver<ServiceEvent>)],
        seen: &mut HashSet<(String, String, String, u16)>,
        discovered: &mut Vec<BonjourServiceRecord>,
    ) -> bool {
        let mut drained_any = false;
        for (svc_type, rx) in receivers {
            while let Ok(event) = rx.try_recv() {
                drained_any = true;
                if let ServiceEvent::ServiceResolved(info) = event {
                    if let Some(rec) = Self::record_from_resolved_info(svc_type, &info) {
                        Self::insert_unique_record(rec, seen, discovered);
                    }
                }
            }
        }
        drained_any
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

        let types = Self::resolve_service_types(service_types);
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
        let mut seen = HashSet::new();
        let mut cancelled = false;

        while Instant::now() < deadline {
            if cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            let drained = Self::drain_mdns_receivers(&receivers, &mut seen, &mut discovered);
            let step = Duration::from_millis(if drained { 10 } else { 25 });
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            tokio::select! {
                _ = cancel.cancelled() => {
                    cancelled = true;
                    break;
                }
                _ = tokio::time::sleep(step.min(remaining)) => {}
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
    fn strip_local_domain_normalize_protocol_mapping_and_dedup_matrix() {
        let strip_cases = [
            ("_sftp-ssh._tcp.local.", "_sftp-ssh._tcp"),
            ("  _ftp._tcp.local  ", "_ftp._tcp"),
            ("_webdav._tcp.", "_webdav._tcp"),
            ("_http._tcp", "_http._tcp"),
        ];
        let mut stripped = 0usize;
        for (raw, expected) in &strip_cases {
            assert_eq!(strip_local_domain(raw), *expected);
            stripped += 1;
        }
        assert_eq!(stripped, strip_cases.len());

        let norm_cases = [
            ("", ""),
            ("   ", ""),
            ("_sftp-ssh._tcp", "_sftp-ssh._tcp.local."),
            ("_ftp._tcp.", "_ftp._tcp.local."),
            ("_webdav._tcp.local", "_webdav._tcp.local."),
            ("_webdavs._tcp.local.", "_webdavs._tcp.local."),
        ];
        for (raw, expected) in &norm_cases {
            assert_eq!(normalize_bonjour_service_type(raw), *expected);
        }

        let proto_cases = [
            ("_sftp-ssh._tcp.", Ok(ProtocolKind::Sftp)),
            ("_ftp._tcp", Ok(ProtocolKind::Ftp)),
            ("_ftps._tcp.local.", Ok(ProtocolKind::FtpExplicitTls)),
            ("_webdav._tcp", Ok(ProtocolKind::WebDav)),
            ("_webdavs._tcp.local.", Ok(ProtocolKind::WebDavHttps)),
            ("_http._tcp", Err(ErrorKind::UnsupportedOperation)),
        ];
        for (svc, expected) in &proto_cases {
            let rec = BonjourServiceRecord {
                instance_name: "Node".into(),
                service_type: (*svc).into(),
                host: "node.local".into(),
                port: 22,
            };
            match expected {
                Ok(p) => assert_eq!(rec.to_protocol_kind().expect("supported"), *p),
                Err(k) => assert_eq!(rec.to_protocol_kind().unwrap_err().kind, *k),
            }
        }

        assert_eq!(
            MdnsBonjourDiscovery::extract_instance_name(
                "Studio NAS._sftp-ssh._tcp.local.",
                "_sftp-ssh._tcp.local."
            ),
            "Studio NAS"
        );
        assert_eq!(
            MdnsBonjourDiscovery::extract_instance_name("FallbackHost.other.", "_ftp._tcp.local."),
            "FallbackHost"
        );
        assert_eq!(
            MdnsBonjourDiscovery::resolve_service_types(&[]).len(),
            DEFAULT_BONJOUR_SERVICE_TYPES.len()
        );

        // Deduplication check
        let mut seen = HashSet::new();
        let mut list = Vec::new();
        let sample = BonjourServiceRecord {
            instance_name: "NAS".into(),
            service_type: "_sftp-ssh._tcp".into(),
            host: "nas.local".into(),
            port: 22,
        };
        MdnsBonjourDiscovery::insert_unique_record(sample.clone(), &mut seen, &mut list);
        MdnsBonjourDiscovery::insert_unique_record(sample, &mut seen, &mut list);
        assert_eq!(list.len(), 1);
    }

    #[tokio::test]
    async fn bonjour_discovery_lifecycle_filtering_and_cancellation_matrix() {
        let mock = MockBonjourDiscovery::with_default_fixtures();
        let cancel = CancellationToken::new();

        let all = mock
            .discover(&[], Duration::from_millis(20), &cancel)
            .await
            .expect("all");
        assert_eq!(all.len(), 3);

        let filtered = mock
            .discover(
                &["_SFTP-SSH._TCP.local.", "_webdavs._tcp"],
                Duration::from_millis(20),
                &cancel,
            )
            .await
            .expect("filtered");
        assert_eq!(filtered.len(), 2);

        let none = mock
            .discover(&["_http._tcp"], Duration::from_millis(20), &cancel)
            .await
            .expect("none");
        assert!(none.is_empty());

        // MdnsBonjourDiscovery safe non-network paths (empty normalized list & pre-cancelled token)
        let mdns = MdnsBonjourDiscovery::new();
        let empty_res = mdns
            .discover(&["   ", "..."], Duration::from_millis(10), &cancel)
            .await
            .expect("empty service types returns empty without opening socket");
        assert!(empty_res.is_empty());

        let pre = CancellationToken::new();
        pre.cancel();
        assert_eq!(
            mock.discover(&[], Duration::from_millis(20), &pre)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Cancelled
        );
        assert_eq!(
            mdns.discover(&[], Duration::from_millis(20), &pre)
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Cancelled
        );
    }
}
