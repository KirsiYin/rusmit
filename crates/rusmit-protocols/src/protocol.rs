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
    fn all_eleven_protocol_families_registered() {
        let families = ProtocolKind::all_families();
        assert_eq!(families.len(), 11);

        let info = ProtocolKind::registry_info();
        assert_eq!(info.len(), 11);

        let unique_ids: HashSet<&str> = families.iter().map(|f| f.canonical_id()).collect();
        assert_eq!(unique_ids.len(), 11);

        for variant in ProtocolKind::all_variants() {
            let roundtrip =
                ProtocolKind::from_sdef_code(variant.sdef_code()).expect("SDEF code resolves");
            assert_eq!(roundtrip, *variant);
        }

        let azcd = ProtocolKind::from_sdef_code("AZCD").expect_err("AZCD is excluded");
        assert_eq!(azcd.kind, ErrorKind::UnsupportedOperation);
    }

    #[test]
    fn sdef_protocol_codes_match_shipped_sdef_one_to_one() {
        let canonical = [
            (ProtocolKind::Ftp, "FTP "),
            (ProtocolKind::FtpImplicitTls, "FSSL"),
            (ProtocolKind::FtpExplicitTls, "FTPS"),
            (ProtocolKind::S3, "S3  "),
            (ProtocolKind::S3IamRole, "IAM "),
            (ProtocolKind::Sftp, "SFTP"),
            (ProtocolKind::WebDav, "WDAV"),
            (ProtocolKind::WebDavHttps, "SDAV"),
            (ProtocolKind::Azure, "AZUR"),
            (ProtocolKind::B2, "BBB2"),
            (ProtocolKind::Box, "BOX "),
            (ProtocolKind::RackspaceCloudFiles, "RSCF"),
            (ProtocolKind::DreamObjects, "DMOB"),
            (ProtocolKind::Dropbox, "DBX "),
            (ProtocolKind::GoogleDrive, "GDRV"),
            (ProtocolKind::OneDrive, "1DRV"),
            (ProtocolKind::OneDriveForBusiness, "1DRB"),
            (ProtocolKind::OpenStackSwift, "SWFT"),
        ];

        assert_eq!(canonical.len(), ProtocolKind::all_variants().len());
        let unique_codes: HashSet<&str> = canonical.iter().map(|(_, code)| *code).collect();
        assert_eq!(unique_codes.len(), 18);

        for (kind, code) in canonical {
            assert_eq!(code.len(), 4, "SDEF code '{code}' must be 4 chars");
            assert_eq!(kind.sdef_code(), code);
            assert_eq!(
                ProtocolKind::from_sdef_code(code).expect("canonical SDEF code resolves"),
                kind
            );
            assert_eq!(
                ProtocolKind::from_sdef_code(&code.trim().to_ascii_lowercase())
                    .expect("case-insensitive trimmed SDEF code resolves"),
                kind
            );
        }

        // Discontinued Amazon Cloud Drive ("AZCD") 4-char code is rejected
        for azcd_input in ["AZCD", "azcd", " AZCD "] {
            let err = ProtocolKind::from_sdef_code(azcd_input)
                .expect_err("AZCD must be rejected as unsupported");
            assert_eq!(err.kind, ErrorKind::UnsupportedOperation);
        }

        // Non-conflicting legacy aliases accepted by from_sdef_code()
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
        for (alias, expected) in legacy_aliases {
            assert_eq!(
                ProtocolKind::from_sdef_code(alias).expect("legacy alias resolves"),
                expected
            );
            assert_eq!(
                ProtocolKind::from_sdef_code(&alias.to_ascii_lowercase())
                    .expect("lowercase legacy alias resolves"),
                expected
            );
        }

        let unknown = ProtocolKind::from_sdef_code("NOPE").expect_err("unknown code fails");
        assert_eq!(unknown.kind, ErrorKind::ConfigurationInvalid);
    }
}
