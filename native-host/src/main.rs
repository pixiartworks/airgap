use std::io;
use std::process::ExitCode;

use native_host::error::{NativeHostError, Result};
use native_host::ipc::default_ipc_endpoint;
use native_host::manifest::{install_manifests, uninstall_manifests, InstallOptions};
use native_host::run_stdio_loop;

#[derive(Debug)]
enum CliAction {
    RunBridge,
    Install(InstallOptions),
    Uninstall { dry_run: bool },
}

fn parse_args() -> Result<CliAction> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I: IntoIterator<Item = String>>(iter: I) -> Result<CliAction> {
    let mut args = iter.into_iter();
    let mut install = false;
    let mut uninstall = false;
    let mut dry_run = false;
    let mut chrome_id: Option<String> = None;
    let mut firefox_id: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--install" => install = true,
            "--uninstall" => uninstall = true,
            "--dry-run" => dry_run = true,
            "--chrome-id" => {
                let val = args.next().ok_or_else(|| {
                    NativeHostError::CliError("--chrome-id requires a value".to_string())
                })?;
                chrome_id = Some(val);
            }
            "--firefox-id" => {
                let val = args.next().ok_or_else(|| {
                    NativeHostError::CliError("--firefox-id requires a value".to_string())
                })?;
                firefox_id = Some(val);
            }
            other => {
                // Browsers pass the extension origin, parent window handle (Windows),
                // or manifest path as extra positional/flag args.
                if other.starts_with("chrome-extension://")
                    || other.starts_with("--parent-window=")
                    || other.ends_with(".json")
                {
                    continue;
                }
                return Err(NativeHostError::CliError(format!(
                    "unknown argument: {other}"
                )));
            }
        }
    }

    if install && uninstall {
        return Err(NativeHostError::CliError(
            "--install and --uninstall cannot be combined".to_string(),
        ));
    }

    if install {
        let exe = std::env::current_exe()?;
        return Ok(CliAction::Install(InstallOptions {
            chrome_extension_id: chrome_id,
            firefox_extension_id: firefox_id,
            host_executable: exe,
            dry_run,
        }));
    }

    if uninstall {
        return Ok(CliAction::Uninstall { dry_run });
    }

    Ok(CliAction::RunBridge)
}

fn run() -> Result<()> {
    match parse_args()? {
        CliAction::Install(opts) => {
            let paths = install_manifests(&opts)?;
            for path in paths {
                eprintln!(
                    "{}: {}",
                    if opts.dry_run { "would install" } else { "installed" },
                    path.display()
                );
            }
            Ok(())
        }
        CliAction::Uninstall { dry_run } => {
            let paths = uninstall_manifests(dry_run)?;
            for path in paths {
                eprintln!(
                    "{}: {}",
                    if dry_run { "would remove" } else { "removed" },
                    path.display()
                );
            }
            Ok(())
        }
        CliAction::RunBridge => {
            let endpoint = default_ipc_endpoint()?;
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut in_lock = stdin.lock();
            let mut out_lock = stdout.lock();
            run_stdio_loop(&mut in_lock, &mut out_lock, &endpoint)
        }
    }
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("native-host error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_browser_parent_window_and_origin_args() {
        let action = parse_args_from([
            "chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef/".to_string(),
            "--parent-window=12345".to_string(),
        ])
        .unwrap();
        assert!(matches!(action, CliAction::RunBridge));
    }

    #[test]
    fn rejects_unknown_flags() {
        let err = parse_args_from(["--bogus-flag".to_string()]).unwrap_err();
        assert!(matches!(err, NativeHostError::CliError(_)));
    }
}
