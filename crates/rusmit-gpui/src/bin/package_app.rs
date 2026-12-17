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
         \x20 --fast           Build release-fast profile (no LTO, incremental)\n\
         \x20 --debug          Build debug profile\n\
         \x20 --skip-build     Bundle an already-built binary without invoking cargo build\n\
         \x20 --skip-smoke     Skip --isolated --smoke-exit launch check\n\
         \x20 --json           Emit JSON summary\n\
         \x20 -h, --help       Show this help message"
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParseArgsError {
    Help,
    MissingOutputValue,
    UnknownOption(String),
}

fn parse_args() -> Result<(BundleConfig, bool), i32> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    match parse_args_from(&raw_args, find_workspace_root().ok()) {
        Ok(parsed) => Ok(parsed),
        Err(ParseArgsError::Help) => {
            print_usage();
            Err(0)
        }
        Err(ParseArgsError::MissingOutputValue) => {
            eprintln!("error: --output requires a directory path");
            Err(2)
        }
        Err(ParseArgsError::UnknownOption(other)) => {
            eprintln!("error: unknown option '{other}'");
            print_usage();
            Err(2)
        }
    }
}

fn parse_args_from<S: AsRef<str>>(
    raw_args: &[S],
    default_workspace_root: Option<PathBuf>,
) -> Result<(BundleConfig, bool), ParseArgsError> {
    let mut cfg = BundleConfig::default();
    let mut output_override: Option<PathBuf> = None;
    let mut json_output = false;

    let mut idx = 0;
    while idx < raw_args.len() {
        match raw_args[idx].as_ref() {
            "--output" => {
                let Some(val) = raw_args.get(idx + 1) else {
                    return Err(ParseArgsError::MissingOutputValue);
                };
                output_override = Some(PathBuf::from(val.as_ref()));
                idx += 1;
            }
            "--release" => {
                cfg.release_profile = true;
                cfg.fast_release = false;
            }
            "--fast" => {
                cfg.release_profile = true;
                cfg.fast_release = true;
            }
            "--debug" => {
                cfg.release_profile = false;
                cfg.fast_release = false;
            }
            "--skip-build" => cfg.skip_build = true,
            "--skip-smoke" => cfg.skip_smoke = true,
            "--verify-launch" => cfg.skip_smoke = false,
            "--json" => json_output = true,
            "-h" | "--help" => return Err(ParseArgsError::Help),
            other => return Err(ParseArgsError::UnknownOption(other.to_string())),
        }
        idx += 1;
    }

    if let Some(dir) = output_override {
        cfg.output_dir = BundleConfig::resolve_output_bundle_path(&dir, DEFAULT_BUNDLE_NAME);
    } else if let Some(root) = default_workspace_root {
        cfg.workspace_root = Some(root.clone());
        cfg.output_dir = root.join("target/bundle/Rusmit.app");
    }

    Ok((cfg, json_output))
}

fn emit_report(report: &rusmit_gpui::bundle::BundleReport, json_output: bool) -> ExitCode {
    if json_output {
        return match serde_json::to_string_pretty(report) {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("failed to serialize bundle report: {e}");
                ExitCode::FAILURE
            }
        };
    }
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
    ExitCode::SUCCESS
}

fn emit_error(err: &str, json_output: bool) -> ExitCode {
    if json_output {
        println!("{}", serde_json::json!({ "ok": false, "error": err }));
    } else {
        eprintln!("package-app error: {err}");
    }
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    let (cfg, json_output) = match parse_args() {
        Ok(parsed) => parsed,
        Err(0) => return ExitCode::SUCCESS,
        Err(_) => return ExitCode::from(2),
    };

    match package_app_bundle(&cfg) {
        Ok(report) => emit_report(&report, json_output),
        Err(err) => emit_error(&err, json_output),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_app_cli_args_matrix() {
        let empty: [&str; 0] = [];
        let (def_cfg, def_json) =
            parse_args_from(&empty, Some(PathBuf::from("/ws"))).expect("defaults");
        assert!(!def_json && def_cfg.release_profile && !def_cfg.skip_build && !def_cfg.skip_smoke);
        assert_eq!(
            def_cfg.output_dir,
            PathBuf::from("/ws/target/bundle/Rusmit.app")
        );

        let (custom_cfg, custom_json) = parse_args_from(
            &[
                "--debug",
                "--skip-build",
                "--skip-smoke",
                "--json",
                "--output",
                "/tmp/out_dir",
            ],
            Some(PathBuf::from("/ws")),
        )
        .expect("custom flags");
        assert!(custom_json && !custom_cfg.release_profile);
        assert!(custom_cfg.skip_build && custom_cfg.skip_smoke);
        assert_eq!(
            custom_cfg.output_dir,
            PathBuf::from("/tmp/out_dir/Rusmit.app")
        );

        let (app_cfg, _) = parse_args_from(
            &[
                "--skip-smoke",
                "--verify-launch",
                "--release",
                "--output",
                "/tmp/Direct.app",
            ],
            None,
        )
        .expect("direct .app");
        assert!(app_cfg.release_profile && !app_cfg.skip_smoke);
        assert_eq!(app_cfg.output_dir, PathBuf::from("/tmp/Direct.app"));

        let (fast_cfg, _) = parse_args_from(&["--fast"], Some(PathBuf::from("/ws"))).expect("fast");
        assert!(fast_cfg.fast_release && fast_cfg.release_profile);
        assert_eq!(fast_cfg.profile_dir_name(), "release-fast");

        assert_eq!(parse_args_from(&["-h"], None), Err(ParseArgsError::Help));
        assert_eq!(
            parse_args_from(&["--help"], None),
            Err(ParseArgsError::Help)
        );
        assert_eq!(
            parse_args_from(&["--output"], None),
            Err(ParseArgsError::MissingOutputValue)
        );
        assert_eq!(
            parse_args_from(&["--bogus"], None),
            Err(ParseArgsError::UnknownOption("--bogus".to_string()))
        );
    }
}
