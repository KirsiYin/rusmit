use clap::Parser;
use rusmit_cli::{Cli, format_cli_error, run_cli_async};
use rusmit_core::{CancellationToken, RusmitResult};
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

fn init_tracing_if_configured() -> bool {
    if std::env::var_os("RUST_LOG").is_none() {
        return false;
    }
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .try_init();
    true
}

fn spawn_signal_cancellation_listener(
    signal_cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        #[cfg(unix)]
        wait_for_unix_termination_signal().await;
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        signal_cancel.cancel();
    })
}

#[cfg(unix)]
async fn wait_for_unix_termination_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigterm = signal(SignalKind::terminate()).ok();
    let term_fut = async {
        match sigterm.as_mut() {
            Some(s) => {
                s.recv().await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term_fut => {}
    }
}

fn map_cli_outcome(
    result: RusmitResult<String>,
    json: bool,
) -> (ExitCode, Option<String>, Option<String>) {
    match result {
        Ok(output) => (ExitCode::SUCCESS, Some(output), None),
        Err(err) => (ExitCode::FAILURE, None, Some(format_cli_error(&err, json))),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = init_tracing_if_configured();
    let cli = Cli::parse();
    let json = cli.json;
    let cancel = CancellationToken::new();
    let _sig_task = spawn_signal_cancellation_listener(cancel.clone());

    let (code, stdout_msg, stderr_msg) = map_cli_outcome(run_cli_async(cli, cancel).await, json);
    if let Some(out) = stdout_msg {
        println!("{out}");
    }
    if let Some(err) = stderr_msg {
        eprintln!("{err}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusmit_core::RusmitError;

    #[tokio::test]
    async fn main_helpers_map_exit_codes_format_errors_and_arm_signals() {
        let (ok_code, out, err) = map_cli_outcome(Ok("ready".to_string()), false);
        assert_eq!(ok_code, ExitCode::SUCCESS);
        assert_eq!(out.as_deref(), Some("ready"));
        assert!(err.is_none());

        let (fail_human, out_h, err_h) =
            map_cli_outcome(Err(RusmitError::auth_failed("denied")), false);
        assert_eq!(fail_human, ExitCode::FAILURE);
        assert!(out_h.is_none());
        assert!(err_h.unwrap_or_default().starts_with("error:"));

        let (fail_json, _, err_j) = map_cli_outcome(Err(RusmitError::not_found("missing")), true);
        assert_eq!(fail_json, ExitCode::FAILURE);
        let parsed: serde_json::Value =
            serde_json::from_str(&err_j.expect("json err")).expect("valid json");
        assert_eq!(parsed["ok"], false);

        let _ = init_tracing_if_configured();
        let cancel = CancellationToken::new();
        let handle = spawn_signal_cancellation_listener(cancel.clone());
        assert!(!cancel.is_cancelled());
        handle.abort();
    }
}
