//! Cross-platform `x-rusmit-oauth://` URL scheme registration and local IPC forwarding.
//!
//! - **macOS:** Handled natively via `Rusmit.app/Contents/Info.plist` (`CFBundleURLSchemes`) and
//!   `Application::on_open_urls`.
//! - **Windows:** Registers `HKCU\Software\Classes\x-rusmit-oauth` (current user, no Admin/UAC)
//!   pointing to the current `rusmit.exe`.
//! - **Linux:** Writes `~/.local/share/applications/rusmit-oauth.desktop` and registers it via
//!   `xdg-mime default` (user-level, no sudo).
//!
//! Because Windows and Linux launch a new process when a browser opens a custom URL scheme,
//! `OAuthIpcListener` binds an ephemeral `127.0.0.1:0` handoff socket protected by a random
//! per-session token in `<storage_root>/oauth_ipc.lock`, and the spawned process forwards the
//! callback URL via `try_forward_oauth_callback` and exits immediately without opening a window.

use rand::RngCore;
use rusmit_core::{CancellationToken, RusmitError, RusmitResult};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::net::TcpListener;

pub const OAUTH_URL_SCHEME: &str = "x-rusmit-oauth";
const IPC_LOCK_FILENAME: &str = "oauth_ipc.lock";

/// Best-effort user-level OS registration for the `x-rusmit-oauth://` URL scheme.
/// Safe to call at startup on every platform; no-op on macOS (handled by `Info.plist`).
pub fn register_custom_url_scheme_if_needed() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let _ = register_scheme_for_executable(&exe);
}

pub fn register_scheme_for_executable(exe: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let _ = exe;
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        register_windows_url_scheme(exe)
    }
    #[cfg(target_os = "linux")]
    {
        register_linux_url_scheme(exe)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = exe;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn register_windows_url_scheme(exe: &Path) -> Result<(), String> {
    use std::process::Command;

    let base_key = format!(r"HKCU\Software\Classes\{OAUTH_URL_SCHEME}");
    let cmd_key = format!(r"{base_key}\shell\open\command");
    let exe_str = exe.to_string_lossy();
    let command_val = format!("\"{exe_str}\" \"%1\"");

    for args in [
        vec![
            "add",
            base_key.as_str(),
            "/ve",
            "/t",
            "REG_SZ",
            "/d",
            "URL:Rusmit OAuth2 Callback",
            "/f",
        ],
        vec![
            "add",
            base_key.as_str(),
            "/v",
            "URL Protocol",
            "/t",
            "REG_SZ",
            "/d",
            "",
            "/f",
        ],
        vec![
            "add",
            cmd_key.as_str(),
            "/ve",
            "/t",
            "REG_SZ",
            "/d",
            command_val.as_str(),
            "/f",
        ],
    ] {
        let status = Command::new("reg")
            .args(&args)
            .status()
            .map_err(|e| format!("failed to run reg.exe: {e}"))?;
        if !status.success() {
            return Err(format!("reg.exe exited with {status}"));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn register_linux_url_scheme(exe: &Path) -> Result<(), String> {
    use std::process::Command;

    let apps_dir = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(|x| PathBuf::from(x).join("applications"))
        .or_else(|| {
            std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share/applications"))
        })
        .ok_or_else(|| "unable to locate XDG applications directory".to_string())?;

    std::fs::create_dir_all(&apps_dir)
        .map_err(|e| format!("failed to create {}: {e}", apps_dir.display()))?;

    let desktop_name = "rusmit-oauth.desktop";
    let desktop_path = apps_dir.join(desktop_name);
    let escaped_exe = exe
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let desktop_contents = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Rusmit OAuth Handler\n\
         Exec=\"{escaped_exe}\" %u\n\
         StartupNotify=false\n\
         NoDisplay=true\n\
         MimeType=x-scheme-handler/{OAUTH_URL_SCHEME};\n"
    );
    std::fs::write(&desktop_path, desktop_contents)
        .map_err(|e| format!("failed to write {}: {e}", desktop_path.display()))?;

    let mime = format!("x-scheme-handler/{OAUTH_URL_SCHEME}");
    let _ = Command::new("xdg-mime")
        .args(["default", desktop_name, &mime])
        .status();
    let _ = Command::new("update-desktop-database")
        .arg(&apps_dir)
        .status();
    Ok(())
}

/// Active ephemeral local IPC listener waiting for a spawned helper process to forward
/// an `x-rusmit-oauth://` callback URL into the running Rusmit instance.
pub struct OAuthIpcListener {
    listener: TcpListener,
    token: String,
    lock_path: PathBuf,
}

impl OAuthIpcListener {
    pub async fn bind(storage_root: &Path) -> RusmitResult<Self> {
        let _ = std::fs::create_dir_all(storage_root);
        let addr: SocketAddr = ([127, 0, 0, 1], 0).into();
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            RusmitError::network_io(format!("failed to bind OAuth IPC handoff socket: {e}"))
        })?;
        let port = listener
            .local_addr()
            .map_err(|e| RusmitError::network_io(format!("failed to read OAuth IPC port: {e}")))?
            .port();

        let mut raw_tok = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut raw_tok);
        let token = hex::encode(raw_tok);

        let lock_path = storage_root.join(IPC_LOCK_FILENAME);
        let payload = format!("{port}:{token}\n");
        std::fs::write(&lock_path, payload)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600));
        }

        Ok(Self {
            listener,
            token,
            lock_path,
        })
    }

    pub async fn wait_for_callback_url(&self, cancel: &CancellationToken) -> RusmitResult<String> {
        loop {
            let (stream, _) = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Err(RusmitError::cancelled("OAuth2 IPC listener cancelled"));
                }
                accepted = self.listener.accept() => {
                    accepted.map_err(|e| {
                        RusmitError::network_io(format!("OAuth IPC accept error: {e}"))
                    })?
                }
            };

            let (reader_half, mut writer_half) = stream.into_split();
            let mut reader = AsyncBufReader::new(reader_half);
            let mut line = String::new();
            let read_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Err(RusmitError::cancelled("OAuth2 IPC read cancelled"));
                }
                res = reader.read_line(&mut line) => res,
            };
            let Ok(n) = read_res else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let trimmed = line.trim();
            if let Some((tok, raw_url)) = trimmed.split_once(' ')
                && tok == self.token
                && raw_url.starts_with(&format!("{OAUTH_URL_SCHEME}://"))
            {
                let _ = writer_half.write_all(b"OK\n").await;
                let _ = writer_half.shutdown().await;
                return Ok(raw_url.to_string());
            }
            let _ = writer_half.write_all(b"ERR\n").await;
            let _ = writer_half.shutdown().await;
        }
    }
}

impl Drop for OAuthIpcListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.lock_path);
    }
}

/// Synchronously forwards an `x-rusmit-oauth://...` URL from a newly spawned OS URL-handler
/// process to an already-running Rusmit instance. Returns `true` if delivered.
pub fn try_forward_oauth_callback(storage_root: &Path, raw_url: &str) -> bool {
    let url = raw_url.trim();
    if !url.starts_with(&format!("{OAUTH_URL_SCHEME}://")) || url.contains(['\r', '\n']) {
        return false;
    }
    let lock_path = storage_root.join(IPC_LOCK_FILENAME);
    let Ok(contents) = std::fs::read_to_string(&lock_path) else {
        return false;
    };
    let Some((port_str, token)) = contents.trim().split_once(':') else {
        return false;
    };
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    if writeln!(stream, "{token} {url}").is_err() {
        return false;
    }
    let _ = stream.flush();
    let mut reader = BufReader::new(stream);
    let mut ack = String::new();
    reader.read_line(&mut ack).is_ok() && ack.trim() == "OK"
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn oauth_ipc_listener_forwards_valid_callback_and_cleans_up_lock() {
        let dir = std::env::temp_dir().join(format!("rusmit_ipc_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let lock_file = dir.join(IPC_LOCK_FILENAME);

        {
            let listener = OAuthIpcListener::bind(&dir).await.expect("bind ipc");
            assert!(lock_file.exists());

            let cancel = CancellationToken::new();
            let dir_for_client = dir.clone();
            let forwarder = tokio::task::spawn_blocking(move || {
                // Non-oauth URLs must be rejected immediately
                assert!(!try_forward_oauth_callback(
                    &dir_for_client,
                    "https://example.com/callback"
                ));
                assert!(try_forward_oauth_callback(
                    &dir_for_client,
                    "x-rusmit-oauth://callback?code=win_linux_code_1&state=st_abc"
                ));
            });

            let received = listener
                .wait_for_callback_url(&cancel)
                .await
                .expect("receive forwarded url");
            forwarder.await.expect("join forwarder");
            assert_eq!(
                received,
                "x-rusmit-oauth://callback?code=win_linux_code_1&state=st_abc"
            );
        }

        // Dropping OAuthIpcListener removes the lock file cleanly
        assert!(!lock_file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
