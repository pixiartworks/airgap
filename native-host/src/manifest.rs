use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::error::{NativeHostError, Result};

/// Native Messaging host identifier registered with all supported browsers.
pub const HOST_NAME: &str = "com.localvault.host";
pub const HOST_DESCRIPTION: &str = "Airgap Native Messaging Host";

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub chrome_extension_id: Option<String>,
    pub firefox_extension_id: Option<String>,
    pub host_executable: PathBuf,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BrowserKind {
    Chromium,
    Firefox,
}

#[derive(Debug, Clone)]
struct BrowserTarget {
    kind: BrowserKind,
    manifest_path: PathBuf,
    #[cfg_attr(not(windows), allow(dead_code))]
    registry_key: &'static str,
}

/// Builds a Chromium-family Native Messaging host manifest JSON object.
pub fn build_chromium_manifest(exe_path: &Path, extension_id: &str) -> serde_json::Value {
    json!({
        "name": HOST_NAME,
        "description": HOST_DESCRIPTION,
        "path": exe_path.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{extension_id}/")]
    })
}

/// Builds a Firefox Native Messaging host manifest JSON object.
pub fn build_firefox_manifest(exe_path: &Path, extension_id: &str) -> serde_json::Value {
    json!({
        "name": HOST_NAME,
        "description": HOST_DESCRIPTION,
        "path": exe_path.to_string_lossy(),
        "type": "stdio",
        "allowed_extensions": [extension_id]
    })
}

fn resolve_browser_targets() -> Result<Vec<BrowserTarget>> {
    #[cfg(not(windows))]
    let file_name = format!("{HOST_NAME}.json");

    #[cfg(target_os = "macos")]
    {
        let app_support = dirs::data_dir().ok_or_else(|| {
            NativeHostError::InstallError("unable to resolve macOS Application Support".to_string())
        })?;
        Ok(vec![
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: app_support.join("Google/Chrome/NativeMessagingHosts").join(&file_name),
                registry_key: "",
            },
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: app_support.join("Chromium/NativeMessagingHosts").join(&file_name),
                registry_key: "",
            },
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: app_support
                    .join("BraveSoftware/Brave-Browser/NativeMessagingHosts")
                    .join(&file_name),
                registry_key: "",
            },
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: app_support.join("Microsoft Edge/NativeMessagingHosts").join(&file_name),
                registry_key: "",
            },
            BrowserTarget {
                kind: BrowserKind::Firefox,
                manifest_path: app_support.join("Mozilla/NativeMessagingHosts").join(&file_name),
                registry_key: "",
            },
        ])
    }

    #[cfg(target_os = "linux")]
    {
        let config_dir = dirs::config_dir().ok_or_else(|| {
            NativeHostError::InstallError("unable to resolve XDG config directory".to_string())
        })?;
        let home_dir = dirs::home_dir().ok_or_else(|| {
            NativeHostError::InstallError("unable to resolve home directory".to_string())
        })?;
        Ok(vec![
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: config_dir.join("google-chrome/NativeMessagingHosts").join(&file_name),
                registry_key: "",
            },
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: config_dir.join("chromium/NativeMessagingHosts").join(&file_name),
                registry_key: "",
            },
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: config_dir
                    .join("BraveSoftware/Brave-Browser/NativeMessagingHosts")
                    .join(&file_name),
                registry_key: "",
            },
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: config_dir.join("microsoft-edge/NativeMessagingHosts").join(&file_name),
                registry_key: "",
            },
            BrowserTarget {
                kind: BrowserKind::Firefox,
                manifest_path: home_dir.join(".mozilla/native-messaging-hosts").join(&file_name),
                registry_key: "",
            },
        ])
    }

    #[cfg(target_os = "windows")]
    {
        let local_app_data = dirs::data_local_dir().ok_or_else(|| {
            NativeHostError::InstallError("unable to resolve %LOCALAPPDATA%".to_string())
        })?;
        let manifests_dir = local_app_data.join("LocalVault").join("manifests");
        let chromium_json = manifests_dir.join("chromium.json");
        let firefox_json = manifests_dir.join("firefox.json");
        Ok(vec![
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: chromium_json.clone(),
                registry_key: "Software\\Google\\Chrome\\NativeMessagingHosts\\com.localvault.host",
            },
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: chromium_json.clone(),
                registry_key: "Software\\Chromium\\NativeMessagingHosts\\com.localvault.host",
            },
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: chromium_json.clone(),
                registry_key: "Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\com.localvault.host",
            },
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: chromium_json,
                registry_key: "Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.localvault.host",
            },
            BrowserTarget {
                kind: BrowserKind::Firefox,
                manifest_path: firefox_json,
                registry_key: "Software\\Mozilla\\NativeMessagingHosts\\com.localvault.host",
            },
        ])
    }
}

/// Validates Chromium extension ID format (32 lowercase characters in `a..=p`).
pub fn validate_chromium_extension_id(id: &str) -> Result<()> {
    if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(NativeHostError::CliError(format!(
            "invalid Chromium extension ID '{id}': expected 32 lowercase characters (a-p)"
        )));
    }
    Ok(())
}

/// Installs Native Messaging manifests (and Windows HKCU registry keys) for requested browsers.
pub fn install_manifests(opts: &InstallOptions) -> Result<Vec<PathBuf>> {
    if opts.chrome_extension_id.is_none() && opts.firefox_extension_id.is_none() {
        return Err(NativeHostError::CliError(
            "provide at least one of --chrome-id or --firefox-id".to_string(),
        ));
    }
    if let Some(ref chrome_id) = opts.chrome_extension_id {
        validate_chromium_extension_id(chrome_id)?;
    }

    let targets = resolve_browser_targets()?;
    install_to_targets(opts, &targets)
}

fn install_to_targets(opts: &InstallOptions, targets: &[BrowserTarget]) -> Result<Vec<PathBuf>> {
    let mut installed_paths = Vec::new();

    for target in targets {
        let manifest_json = match target.kind {
            BrowserKind::Chromium => {
                let Some(ref chrome_id) = opts.chrome_extension_id else {
                    continue;
                };
                build_chromium_manifest(&opts.host_executable, chrome_id)
            }
            BrowserKind::Firefox => {
                let Some(ref firefox_id) = opts.firefox_extension_id else {
                    continue;
                };
                build_firefox_manifest(&opts.host_executable, firefox_id)
            }
        };

        if !opts.dry_run {
            if let Some(parent) = target.manifest_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let formatted = serde_json::to_string_pretty(&manifest_json)?;
            fs::write(&target.manifest_path, formatted)?;
            register_windows_key(target)?;
        }

        if !installed_paths.contains(&target.manifest_path) {
            installed_paths.push(target.manifest_path.clone());
        }
    }

    Ok(installed_paths)
}

/// Uninstalls Native Messaging manifests (and Windows HKCU registry keys).
pub fn uninstall_manifests(dry_run: bool) -> Result<Vec<PathBuf>> {
    let targets = resolve_browser_targets()?;
    uninstall_from_targets(&targets, dry_run)
}

fn uninstall_from_targets(targets: &[BrowserTarget], dry_run: bool) -> Result<Vec<PathBuf>> {
    let mut removed_paths = Vec::new();

    for target in targets {
        let existed = target.manifest_path.exists();
        if !dry_run {
            if existed {
                fs::remove_file(&target.manifest_path)?;
            }
            unregister_windows_key(target)?;
        }

        if existed && !removed_paths.contains(&target.manifest_path) {
            removed_paths.push(target.manifest_path.clone());
        }
    }

    Ok(removed_paths)
}

#[cfg(windows)]
fn register_windows_key(target: &BrowserTarget) -> Result<()> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    if target.registry_key.is_empty() {
        return Ok(());
    }
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu.create_subkey(target.registry_key)?;
    key.set_value("", &target.manifest_path.to_string_lossy().as_ref())?;
    Ok(())
}

#[cfg(not(windows))]
fn register_windows_key(_target: &BrowserTarget) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
fn unregister_windows_key(target: &BrowserTarget) -> Result<()> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    if target.registry_key.is_empty() {
        return Ok(());
    }
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let _ = hkcu.delete_subkey_all(target.registry_key);
    Ok(())
}

#[cfg(not(windows))]
fn unregister_windows_key(_target: &BrowserTarget) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn builds_valid_chromium_and_firefox_manifests() {
        let exe = PathBuf::from("/usr/local/bin/native-host");
        let chrome = build_chromium_manifest(&exe, "abcdefghijklmnopabcdefghijklmnop");
        assert_eq!(chrome["name"], HOST_NAME);
        assert_eq!(chrome["type"], "stdio");
        assert_eq!(
            chrome["allowed_origins"][0],
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
        );

        let firefox = build_firefox_manifest(&exe, "localvault@example.org");
        assert_eq!(firefox["allowed_extensions"][0], "localvault@example.org");
    }

    #[test]
    fn install_and_uninstall_dry_run_and_tempdir() {
        let dir = tempdir().unwrap();
        let chrome_path = dir.path().join("chrome/com.localvault.host.json");
        let ff_path = dir.path().join("firefox/com.localvault.host.json");

        let targets = vec![
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: chrome_path.clone(),
                registry_key: "",
            },
            BrowserTarget {
                kind: BrowserKind::Firefox,
                manifest_path: ff_path.clone(),
                registry_key: "",
            },
        ];

        let dry_opts = InstallOptions {
            chrome_extension_id: Some("test-chrome-id".to_string()),
            firefox_extension_id: Some("test@firefox".to_string()),
            host_executable: PathBuf::from("/tmp/native-host"),
            dry_run: true,
        };
        let dry_paths = install_to_targets(&dry_opts, &targets).unwrap();
        assert_eq!(dry_paths.len(), 2);
        assert!(!chrome_path.exists());
        assert!(!ff_path.exists());

        let live_opts = InstallOptions {
            dry_run: false,
            ..dry_opts
        };
        install_to_targets(&live_opts, &targets).unwrap();
        assert!(chrome_path.exists());
        assert!(ff_path.exists());

        uninstall_from_targets(&targets, false).unwrap();
        assert!(!chrome_path.exists());
        assert!(!ff_path.exists());
    }

    #[test]
    fn rejects_invalid_chrome_extension_id_and_reports_only_existing_removals() {
        assert!(validate_chromium_extension_id("abcdefghijklmnopabcdefghijklmnop").is_ok());
        assert!(validate_chromium_extension_id("too-short").is_err());
        assert!(validate_chromium_extension_id("abcdefghijklmnopqrstuvwxyzabcdef").is_err());

        let dir = tempdir().unwrap();
        let existing = dir.path().join("chrome/com.localvault.host.json");
        let missing = dir.path().join("firefox/com.localvault.host.json");
        fs::create_dir_all(existing.parent().unwrap()).unwrap();
        fs::write(&existing, "{}").unwrap();

        let targets = vec![
            BrowserTarget {
                kind: BrowserKind::Chromium,
                manifest_path: existing.clone(),
                registry_key: "",
            },
            BrowserTarget {
                kind: BrowserKind::Firefox,
                manifest_path: missing.clone(),
                registry_key: "",
            },
        ];

        let removed = uninstall_from_targets(&targets, false).unwrap();
        assert_eq!(removed, vec![existing]);
    }
}
