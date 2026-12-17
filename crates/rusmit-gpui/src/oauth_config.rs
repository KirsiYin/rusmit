//! Build-time default OAuth 2.0 credentials (loaded from workspace `.env` via `build.rs`).
//!
//! All defaults are empty strings unless provided via `.env` / `.env.local` or environment
//! variables during local builds. Users can still override the App Key / Client ID in the UI.

use rusmit_protocols::ProtocolKind;

pub const DEFAULT_DROPBOX_CLIENT_ID: &str = env!("RUSMIT_BUILD_DEFAULT_DROPBOX_CLIENT_ID");
pub const DEFAULT_DROPBOX_CLIENT_SECRET: &str = env!("RUSMIT_BUILD_DEFAULT_DROPBOX_CLIENT_SECRET");

/// Custom macOS URL scheme registered in `Info.plist` (`bundle.rs`) so OAuth callbacks return
/// directly to `Rusmit.app` without binding a localhost HTTP port.
pub const OAUTH_CUSTOM_REDIRECT_URI: &str = "x-rusmit-oauth://callback";

pub fn default_oauth_client_id(protocol: ProtocolKind) -> &'static str {
    match protocol {
        ProtocolKind::Dropbox => DEFAULT_DROPBOX_CLIENT_ID.trim(),
        _ => "",
    }
}

pub fn default_oauth_client_secret(protocol: ProtocolKind) -> Option<&'static str> {
    match protocol {
        ProtocolKind::Dropbox => {
            let trimmed = DEFAULT_DROPBOX_CLIENT_SECRET.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }
        _ => None,
    }
}

pub fn has_default_oauth_client_id(protocol: ProtocolKind) -> bool {
    !default_oauth_client_id(protocol).is_empty()
}

pub fn effective_oauth_client_id(protocol: ProtocolKind, form_client_id: &str) -> String {
    let trimmed = form_client_id.trim();
    if !trimmed.is_empty() {
        trimmed.to_string()
    } else {
        default_oauth_client_id(protocol).to_string()
    }
}

/// Returns the configured build-time client secret only when the effective client ID matches
/// the build-time default client ID (never leaks the default secret to a user-overridden App Key).
pub fn effective_oauth_client_secret(
    protocol: ProtocolKind,
    effective_client_id: &str,
) -> Option<String> {
    let default_id = default_oauth_client_id(protocol);
    if default_id.is_empty() || effective_client_id.trim() != default_id {
        return None;
    }
    default_oauth_client_secret(protocol).map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_oauth_client_id_prefers_user_override_and_guards_secret() {
        assert_eq!(
            effective_oauth_client_id(ProtocolKind::Dropbox, "  custom-app-key  "),
            "custom-app-key"
        );
        assert_eq!(
            effective_oauth_client_id(ProtocolKind::Dropbox, "   "),
            DEFAULT_DROPBOX_CLIENT_ID.trim()
        );
        // Secret must never be attached for an unrelated custom client ID
        assert!(effective_oauth_client_secret(ProtocolKind::Dropbox, "other-key").is_none());
        assert!(effective_oauth_client_secret(ProtocolKind::GoogleDrive, "any").is_none());
    }
}
