//! `package-app` Clean-Room macOS `.app` bundler CLI.

use rusmit_gpui::bundle::{
    BundleConfig, DEFAULT_BUNDLE_NAME, find_workspace_root, package_app_bundle,
};
use std::path::PathBuf;
use std::process::ExitCode;

fn print_usage() {
    eprintln!(
        "Usage: package-app [OPTIONS]\n\
         \n\
         Options:\n\
         \x20 --output <dir>   Output directory or .app path (default: target/bundle)\n\
         \x20 --release        Build release profile (default)\n\
         \x20 --debug          Build debug profile\n\
         \x20 --skip-build     Bundle an already-built binary without invoking cargo build\n\
         \x20 --skip-smoke     Skip --isolated --smoke-exit launch check\n\
         \x20 --json           Emit JSON summary\n\
         \x20 -h, --help       Show this help message"
    );
}

fn parse_args() -> Result<(BundleConfig, bool), i32> {
    let mut cfg = BundleConfig::default();
    let mut output_override: Option<PathBuf> = None;
    let mut json_output = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--output" => {
                let Some(val) = args.next() else {
                    eprintln!("error: --output requires a directory path");
                    return Err(2);
                };
                output_override = Some(PathBuf::from(val));
            }
            "--release" => cfg.release_profile = true,
            "--debug" => cfg.release_profile = false,
            "--skip-build" => cfg.skip_build = true,
            "--skip-smoke" => cfg.skip_smoke = true,
            "--verify-launch" => cfg.skip_smoke = false,
            "--json" => json_output = true,
            "-h" | "--help" => {
                print_usage();
                return Err(0);
            }
            other => {
                eprintln!("error: unknown option '{other}'");
                print_usage();
                return Err(2);
            }
        }
    }

    if let Some(dir) = output_override {
        cfg.output_dir = BundleConfig::resolve_output_bundle_path(&dir, DEFAULT_BUNDLE_NAME);
    } else if let Ok(root) = find_workspace_root() {
        cfg.workspace_root = Some(root.clone());
        cfg.output_dir = root.join("target/bundle/Rusmit.app");
    }

    Ok((cfg, json_output))
}

fn main() -> ExitCode {
    let (cfg, json_output) = match parse_args() {
        Ok(parsed) => parsed,
        Err(0) => return ExitCode::SUCCESS,
        Err(_) => return ExitCode::from(2),
    };

    match package_app_bundle(&cfg) {
        Ok(report) => {
            if json_output {
                match serde_json::to_string_pretty(&report) {
                    Ok(json) => println!("{json}"),
                    Err(e) => {
                        eprintln!("failed to serialize bundle report: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "Packaged Clean-Room bundle: {}\n  Binary: {}\n  Profile: {}\n  Icon: {} bytes (.icns)\n  Signed: {}\n  Clean-Room Audit: clean={} (nibs={}, cars={}, forbidden={})\n  Smoke Launch: {:?}",
                    report.bundle_path.display(),
                    report.binary_source_path.display(),
                    report.profile,
                    report.icns_bytes,
                    report.signed,
                    report.audit.clean,
                    report.audit.nib_count,
                    report.audit.car_count,
                    report.audit.forbidden_hits.len(),
                    report.smoke_verified
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            if json_output {
                let err_json = serde_json::json!({
                    "ok": false,
                    "error": err,
                });
                println!("{err_json}");
            } else {
                eprintln!("package-app error: {err}");
            }
            ExitCode::FAILURE
        }
    }
}
