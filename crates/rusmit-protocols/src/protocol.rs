use rusmit_core::{RusmitError, RusmitResult};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolFamily {
    Ftp,
    Sftp,
    WebDav,
    S3,
    B2,
    Azure,
    OpenStackSwift,
    GoogleDrive,
    Dropbox,
    Box,
    OneDrive,
}

impl ProtocolFamily {
    pub fn canonical_id(self) -> &'static str {
        match self {
            Self::Ftp => "ftp",
            Self::Sftp => "sftp",
            Self::WebDav => "webdav",
            Self::S3 => "s3",
            Self::B2 => "b2",
            Self::Azure => "azure",
            Self::OpenStackSwift => "swift",
            Self::GoogleDrive => "google_drive",
            Self::Dropbox => "dropbox",
            Self::Box => "box",
            Self::OneDrive => "onedrive",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Ftp => "FTP / FTPS",
            Self::Sftp => "SFTP",
            Self::WebDav => "WebDAV",
            Self::S3 => "Amazon S3",
            Self::B2 => "Backblaze B2",
            Self::Azure => "Microsoft Azure",
            Self::OpenStackSwift => "OpenStack Swift",
            Self::GoogleDrive => "Google Drive",
            Self::Dropbox => "Dropbox",
            Self::Box => "Box",
            Self::OneDrive => "Microsoft OneDrive",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    Ftp,
    FtpImplicitTls,
    FtpExplicitTls,
    Sftp,
    WebDav,
    WebDavHttps,
    S3,
    S3IamRole,
    DreamObjects,
    B2,
    Azure,
    OpenStackSwift,
    RackspaceCloudFiles,
    GoogleDrive,
    Dropbox,
    Box,
    OneDrive,
    OneDriveForBusiness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolInfo {
    pub family: ProtocolFamily,
    pub family_id: String,
    pub display_name: String,
    pub default_variant: ProtocolKind,
    pub variants: Vec<ProtocolKind>,
    pub default_port: u16,
    pub supports_tls: bool,
}

impl ProtocolKind {
    pub const LABEL_SFTP: &'static str = "SFTP";
    pub const LABEL_FTP: &'static str = "FTP";

    pub const ALL_FAMILIES: [ProtocolFamily; 11] = [
        ProtocolFamily::Ftp,
        ProtocolFamily::Sftp,
        ProtocolFamily::WebDav,
        ProtocolFamily::S3,
        ProtocolFamily::B2,
        ProtocolFamily::Azure,
        ProtocolFamily::OpenStackSwift,
        ProtocolFamily::GoogleDrive,
        ProtocolFamily::Dropbox,
        ProtocolFamily::Box,
        ProtocolFamily::OneDrive,
    ];

    pub const ALL_VARIANTS: [ProtocolKind; 18] = [
        Self::Ftp,
        Self::FtpImplicitTls,
        Self::FtpExplicitTls,
        Self::Sftp,
        Self::WebDav,
        Self::WebDavHttps,
        Self::S3,
        Self::S3IamRole,
        Self::DreamObjects,
        Self::B2,
        Self::Azure,
        Self::OpenStackSwift,
        Self::RackspaceCloudFiles,
        Self::GoogleDrive,
        Self::Dropbox,
        Self::Box,
        Self::OneDrive,
        Self::OneDriveForBusiness,
    ];

    pub fn all_families() -> &'static [ProtocolFamily] {
        &Self::ALL_FAMILIES
    }

    pub fn all_variants() -> &'static [ProtocolKind] {
        &Self::ALL_VARIANTS
    }

    pub fn family(self) -> ProtocolFamily {
        match self {
            Self::Ftp | Self::FtpImplicitTls | Self::FtpExplicitTls => ProtocolFamily::Ftp,
            Self::Sftp => ProtocolFamily::Sftp,
            Self::WebDav | Self::WebDavHttps => ProtocolFamily::WebDav,
            Self::S3 | Self::S3IamRole | Self::DreamObjects => ProtocolFamily::S3,
            Self::B2 => ProtocolFamily::B2,
            Self::Azure => ProtocolFamily::Azure,
            Self::OpenStackSwift | Self::RackspaceCloudFiles => ProtocolFamily::OpenStackSwift,
            Self::GoogleDrive => ProtocolFamily::GoogleDrive,
            Self::Dropbox => ProtocolFamily::Dropbox,
            Self::Box => ProtocolFamily::Box,
            Self::OneDrive | Self::OneDriveForBusiness => ProtocolFamily::OneDrive,
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Ftp | Self::FtpExplicitTls => 21,
            Self::FtpImplicitTls => 990,
            Self::Sftp => 22,
            Self::WebDav => 80,
            Self::WebDavHttps
            | Self::S3
            | Self::S3IamRole
            | Self::DreamObjects
            | Self::B2
            | Self::Azure
            | Self::OpenStackSwift
            | Self::RackspaceCloudFiles
            | Self::GoogleDrive
            | Self::Dropbox
            | Self::Box
            | Self::OneDrive
            | Self::OneDriveForBusiness => 443,
        }
    }

    pub fn uses_tls(self) -> bool {
        !matches!(self, Self::Ftp | Self::WebDav)
    }

    pub fn sdef_code(self) -> &'static str {
        match self {
            Self::Ftp => "FTP ",
            Self::FtpImplicitTls => "FSSL",
            Self::FtpExplicitTls => "FTPS",
            Self::Sftp => "SFTP",
            Self::WebDav => "WDAV",
            Self::WebDavHttps => "SDAV",
            Self::S3 => "S3  ",
            Self::S3IamRole => "IAM ",
            Self::DreamObjects => "DMOB",
            Self::B2 => "BBB2",
            Self::Azure => "AZUR",
            Self::OpenStackSwift => "SWFT",
            Self::RackspaceCloudFiles => "RSCF",
            Self::GoogleDrive => "GDRV",
            Self::Dropbox => "DBX ",
            Self::Box => "BOX ",
            Self::OneDrive => "1DRV",
            Self::OneDriveForBusiness => "1DRB",
        }
    }

    pub fn from_sdef_code(code: &str) -> RusmitResult<Self> {
        let normalized = code.trim().to_ascii_uppercase();
        match normalized.as_str() {
            "FTP" => Ok(Self::Ftp),
            "FSSL" => Ok(Self::FtpImplicitTls),
            "FTPS" | "FTPE" => Ok(Self::FtpExplicitTls),
            "S3" => Ok(Self::S3),
            "IAM" | "S3IM" => Ok(Self::S3IamRole),
            "SFTP" => Ok(Self::Sftp),
            "WDAV" => Ok(Self::WebDav),
            "SDAV" | "WDVS" => Ok(Self::WebDavHttps),
            "AZUR" => Ok(Self::Azure),
            "BBB2" | "B2" => Ok(Self::B2),
            "BOX" => Ok(Self::Box),
            "RSCF" | "CLDF" => Ok(Self::RackspaceCloudFiles),
            "DMOB" | "DRMO" => Ok(Self::DreamObjects),
            "DBX" | "DBOX" => Ok(Self::Dropbox),
            "GDRV" => Ok(Self::GoogleDrive),
            "1DRV" | "ONED" => Ok(Self::OneDrive),
            "1DRB" | "ONEB" => Ok(Self::OneDriveForBusiness),
            "SWFT" => Ok(Self::OpenStackSwift),
            "AZCD" => Err(RusmitError::unsupported(
                "Amazon Cloud Drive (AZCD) was discontinued upstream and is excluded",
            )),
            _ => Err(RusmitError::configuration_invalid(format!(
                "unknown SDEF protocol code '{code}'"
            ))),
        }
    }

    pub fn registry_info() -> Vec<ProtocolInfo> {
        Self::ALL_FAMILIES
            .iter()
            .map(|&family| {
                let variants: Vec<ProtocolKind> = Self::ALL_VARIANTS
                    .iter()
                    .copied()
                    .filter(|v| v.family() == family)
                    .collect();
                let default_variant = variants[0];
                ProtocolInfo {
                    family,
                    family_id: family.canonical_id().to_string(),
                    display_name: family.display_name().to_string(),
                    default_variant,
                    default_port: default_variant.default_port(),
                    supports_tls: variants.iter().any(|v| v.uses_tls()),
                    variants,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::ErrorKind;
    use std::collections::HashSet;

    #[test]
    fn protocol_matrix_covers_all_families_variants_ports_tls_and_sdef() {
        let families = ProtocolKind::all_families();
        let info = ProtocolKind::registry_info();
        assert_eq!(families.len(), 11);
        assert_eq!(info.len(), 11);

        let expected_families = [
            (ProtocolFamily::Ftp, "ftp", "FTP / FTPS", 21, true, 3),
            (ProtocolFamily::Sftp, "sftp", "SFTP", 22, true, 1),
            (ProtocolFamily::WebDav, "webdav", "WebDAV", 80, true, 2),
            (ProtocolFamily::S3, "s3", "Amazon S3", 443, true, 3),
            (ProtocolFamily::B2, "b2", "Backblaze B2", 443, true, 1),
            (
                ProtocolFamily::Azure,
                "azure",
                "Microsoft Azure",
                443,
                true,
                1,
            ),
            (
                ProtocolFamily::OpenStackSwift,
                "swift",
                "OpenStack Swift",
                443,
                true,
                2,
            ),
            (
                ProtocolFamily::GoogleDrive,
                "google_drive",
                "Google Drive",
                443,
                true,
                1,
            ),
            (ProtocolFamily::Dropbox, "dropbox", "Dropbox", 443, true, 1),
            (ProtocolFamily::Box, "box", "Box", 443, true, 1),
            (
                ProtocolFamily::OneDrive,
                "onedrive",
                "Microsoft OneDrive",
                443,
                true,
                2,
            ),
        ];
        for (idx, (fam, id, disp, port, tls, count)) in expected_families.into_iter().enumerate() {
            assert_eq!(fam.canonical_id(), id);
            assert_eq!(fam.display_name(), disp);
            assert_eq!(info[idx].family, fam);
            assert_eq!(info[idx].family_id, id);
            assert_eq!(info[idx].display_name, disp);
            assert_eq!(info[idx].default_port, port);
            assert_eq!(info[idx].supports_tls, tls);
            assert_eq!(info[idx].variants.len(), count);
        }

        let variant_matrix = [
            (ProtocolKind::Ftp, ProtocolFamily::Ftp, 21, false, "FTP "),
            (
                ProtocolKind::FtpImplicitTls,
                ProtocolFamily::Ftp,
                990,
                true,
                "FSSL",
            ),
            (
                ProtocolKind::FtpExplicitTls,
                ProtocolFamily::Ftp,
                21,
                true,
                "FTPS",
            ),
            (ProtocolKind::Sftp, ProtocolFamily::Sftp, 22, true, "SFTP"),
            (
                ProtocolKind::WebDav,
                ProtocolFamily::WebDav,
                80,
                false,
                "WDAV",
            ),
            (
                ProtocolKind::WebDavHttps,
                ProtocolFamily::WebDav,
                443,
                true,
                "SDAV",
            ),
            (ProtocolKind::S3, ProtocolFamily::S3, 443, true, "S3  "),
            (
                ProtocolKind::S3IamRole,
                ProtocolFamily::S3,
                443,
                true,
                "IAM ",
            ),
            (
                ProtocolKind::DreamObjects,
                ProtocolFamily::S3,
                443,
                true,
                "DMOB",
            ),
            (ProtocolKind::B2, ProtocolFamily::B2, 443, true, "BBB2"),
            (
                ProtocolKind::Azure,
                ProtocolFamily::Azure,
                443,
                true,
                "AZUR",
            ),
            (
                ProtocolKind::OpenStackSwift,
                ProtocolFamily::OpenStackSwift,
                443,
                true,
                "SWFT",
            ),
            (
                ProtocolKind::RackspaceCloudFiles,
                ProtocolFamily::OpenStackSwift,
                443,
                true,
                "RSCF",
            ),
            (
                ProtocolKind::GoogleDrive,
                ProtocolFamily::GoogleDrive,
                443,
                true,
                "GDRV",
            ),
            (
                ProtocolKind::Dropbox,
                ProtocolFamily::Dropbox,
                443,
                true,
                "DBX ",
            ),
            (ProtocolKind::Box, ProtocolFamily::Box, 443, true, "BOX "),
            (
                ProtocolKind::OneDrive,
                ProtocolFamily::OneDrive,
                443,
                true,
                "1DRV",
            ),
            (
                ProtocolKind::OneDriveForBusiness,
                ProtocolFamily::OneDrive,
                443,
                true,
                "1DRB",
            ),
        ];
        assert_eq!(variant_matrix.len(), ProtocolKind::all_variants().len());
        let unique_codes: HashSet<&str> = variant_matrix.iter().map(|r| r.4).collect();
        assert_eq!(unique_codes.len(), 18);

        for (kind, fam, port, tls, code) in variant_matrix {
            assert_eq!(kind.family(), fam);
            assert_eq!(kind.default_port(), port);
            assert_eq!(kind.uses_tls(), tls);
            assert_eq!(kind.sdef_code(), code);
            assert_eq!(ProtocolKind::from_sdef_code(code).unwrap(), kind);
            assert_eq!(
                ProtocolKind::from_sdef_code(&code.trim().to_ascii_lowercase()).unwrap(),
                kind
            );
        }
    }

    #[test]
    fn sdef_legacy_aliases_and_rejections_matrix() {
        let legacy_aliases = [
            ("FTPE", ProtocolKind::FtpExplicitTls),
            ("WDVS", ProtocolKind::WebDavHttps),
            ("S3IM", ProtocolKind::S3IamRole),
            ("DRMO", ProtocolKind::DreamObjects),
            ("B2", ProtocolKind::B2),
            ("CLDF", ProtocolKind::RackspaceCloudFiles),
            ("DBOX", ProtocolKind::Dropbox),
            ("ONED", ProtocolKind::OneDrive),
            ("ONEB", ProtocolKind::OneDriveForBusiness),
        ];
        assert_eq!(legacy_aliases.len(), 9);
        for (alias, expected) in legacy_aliases {
            assert_eq!(ProtocolKind::from_sdef_code(alias).unwrap(), expected);
            assert_eq!(
                ProtocolKind::from_sdef_code(&alias.to_ascii_lowercase()).unwrap(),
                expected
            );
        }
        for azcd in ["AZCD", "azcd", " AZCD "] {
            assert_eq!(
                ProtocolKind::from_sdef_code(azcd).unwrap_err().kind,
                ErrorKind::UnsupportedOperation
            );
        }
        let unknown = ProtocolKind::from_sdef_code("NOPE").expect_err("unknown code fails");
        assert_eq!(unknown.kind, ErrorKind::ConfigurationInvalid);
    }
}
