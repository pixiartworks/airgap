use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use core_crypto::{KdfParams, UnlockedVault, VaultError};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use native_host::ipc::{default_ipc_endpoint, IpcEndpoint};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::error::DesktopError;

pub type SharedVaultState = Arc<Mutex<VaultRuntime>>;

#[derive(Debug, Clone, Serialize)]
pub struct VaultStatus {
    pub initialized: bool,
    pub unlocked: bool,
    pub vault_path: String,
    pub entry_count: Option<usize>,
    pub auto_lock_minutes: Option<u64>,
    pub socket_path: String,
}

pub struct VaultRuntime {
    pub vault_path: PathBuf,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub socket_endpoint: IpcEndpoint,
    pub unlocked: Option<UnlockedVault>,
    pub last_activity: Instant,
    pub auto_lock_minutes: Option<u64>,
    pub clipboard_clear_token: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSettings {
    auto_lock_minutes: Option<u64>,
}

fn settings_path_for(vault_path: &std::path::Path) -> PathBuf {
    vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("settings.json")
}

fn load_auto_lock_setting(vault_path: &std::path::Path) -> Option<PersistedSettings> {
    let path = settings_path_for(vault_path);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_auto_lock_setting(
    vault_path: &std::path::Path,
    auto_lock_minutes: Option<u64>,
) -> Result<(), DesktopError> {
    let path = settings_path_for(vault_path);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    fs::create_dir_all(parent)?;

    let bytes = serde_json::to_vec_pretty(&PersistedSettings { auto_lock_minutes })
        .map_err(|e| DesktopError::InvalidInput(e.to_string()))?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.as_file_mut().write_all(&bytes)?;
    tmp.as_file_mut().flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path).map_err(|e| DesktopError::Io(e.error))?;
    Ok(())
}

impl VaultRuntime {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn new() -> Result<Self, DesktopError> {
        let home = dirs::home_dir().ok_or_else(|| {
            DesktopError::InvalidInput("unable to resolve home directory".to_string())
        })?;
        let vault_path = home.join(".local-vault").join("vault.lvault");
        let socket_endpoint = default_ipc_endpoint()?;
        Ok(Self::with_paths(vault_path, socket_endpoint))
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn with_paths(vault_path: PathBuf, socket_endpoint: IpcEndpoint) -> Self {
        let auto_lock_minutes = load_auto_lock_setting(&vault_path)
            .map(|s| s.auto_lock_minutes)
            .unwrap_or(Some(5));
        Self {
            vault_path,
            socket_endpoint,
            unlocked: None,
            last_activity: Instant::now(),
            auto_lock_minutes,
            clipboard_clear_token: 0,
        }
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    pub fn for_vault_path(vault_path: PathBuf) -> Self {
        let auto_lock_minutes = load_auto_lock_setting(&vault_path)
            .map(|s| s.auto_lock_minutes)
            .unwrap_or(Some(5));
        Self {
            vault_path,
            unlocked: None,
            last_activity: Instant::now(),
            auto_lock_minutes,
            clipboard_clear_token: 0,
        }
    }

    pub fn save_settings(&self) -> Result<(), DesktopError> {
        save_auto_lock_setting(&self.vault_path, self.auto_lock_minutes)
    }

    pub fn status(&self) -> VaultStatus {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let socket_path = self.socket_endpoint.display_label();
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let socket_path = String::new();

        VaultStatus {
            initialized: self.vault_path.exists(),
            unlocked: self.unlocked.is_some(),
            vault_path: self.vault_path.display().to_string(),
            entry_count: self.unlocked.as_ref().map(|v| v.list_entries().len()),
            auto_lock_minutes: self.auto_lock_minutes,
            socket_path,
        }
    }

    pub fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    pub fn create(&mut self, master_password: Zeroizing<String>) -> Result<(), DesktopError> {
        if self.vault_path.exists() {
            return Err(DesktopError::AlreadyInitialized(
                self.vault_path.display().to_string(),
            ));
        }
        if master_password.len() < 8 {
            return Err(DesktopError::InvalidInput(
                "master password must be at least 8 characters".to_string(),
            ));
        }
        let vault = UnlockedVault::create(&self.vault_path, master_password, KdfParams::default())?;
        self.unlocked = Some(vault);
        self.touch();
        Ok(())
    }

    pub fn unlock(&mut self, master_password: Zeroizing<String>) -> Result<(), DesktopError> {
        if !self.vault_path.exists() {
            return Err(DesktopError::NotInitialized);
        }
        let vault = UnlockedVault::unlock(&self.vault_path, master_password).map_err(|err| {
            match err {
                VaultError::AuthenticationFailed => DesktopError::WrongPassword,
                other => DesktopError::Vault(other),
            }
        })?;
        self.unlocked = Some(vault);
        self.touch();
        Ok(())
    }

    /// Drops and zeroizes the in-memory `UnlockedVault`. Returns `true` if it was unlocked.
    pub fn lock(&mut self) -> bool {
        if let Some(vault) = self.unlocked.take() {
            vault.lock();
            true
        } else {
            false
        }
    }

    /// Checks whether the inactivity timeout has elapsed and locks if so.
    pub fn check_auto_lock(&mut self) -> bool {
        let Some(minutes) = self.auto_lock_minutes else {
            return false;
        };
        if self.unlocked.is_some()
            && self.last_activity.elapsed() >= Duration::from_secs(minutes.saturating_mul(60))
        {
            return self.lock();
        }
        false
    }

    pub fn next_clipboard_token(&mut self) -> u64 {
        self.clipboard_clear_token = self.clipboard_clear_token.wrapping_add(1);
        self.clipboard_clear_token
    }
}

/// Schedules a 20-second clipboard wipe that clears the system clipboard only if
/// no newer copy occurred and the clipboard still holds `secret`.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn schedule_clipboard_clear(
    secret: Zeroizing<String>,
    token: u64,
    state: SharedVaultState,
) {
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        let still_current = state
            .lock()
            .map(|guard| guard.clipboard_clear_token == token)
            .unwrap_or(false);
        if !still_current {
            return;
        }
        let _ = tauri::async_runtime::spawn_blocking(move || {
            if let Ok(mut cb) = arboard::Clipboard::new() {
                if let Ok(current) = cb.get_text() {
                    if current == secret.as_str() {
                        let _ = cb.set_text(String::new());
                    }
                }
            }
        })
        .await;
    });
}

#[cfg(any(target_os = "android", target_os = "ios"))]
pub fn schedule_clipboard_clear(
    secret: Zeroizing<String>,
    token: u64,
    state: SharedVaultState,
    app: tauri::AppHandle,
) {
    use tauri_plugin_clipboard_manager::ClipboardExt;
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(20)).await;
        let still_current = state
            .lock()
            .map(|guard| guard.clipboard_clear_token == token)
            .unwrap_or(false);
        if !still_current {
            return;
        }
        if let Ok(current) = app.clipboard().read_text() {
            if current == secret.as_str() {
                let _ = app.clipboard().write_text(String::new());
            }
        }
    });
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod tests {
    use super::*;
    use native_host::ipc::IpcEndpoint;

    #[test]
    fn schedule_clipboard_clear_runs_without_caller_tokio_context() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.lvault");
        #[cfg(unix)]
        let endpoint = IpcEndpoint::UnixSocket(dir.path().join("daemon.sock"));
        #[cfg(windows)]
        let endpoint = IpcEndpoint::WindowsNamedPipe(format!(
            r"\\.\pipe\local-vault-state-test-{}",
            uuid::Uuid::new_v4()
        ));

        let mut runtime = VaultRuntime::with_paths(vault_path, endpoint);
        let stale_token = runtime.next_clipboard_token();
        let _newer_token = runtime.next_clipboard_token();
        let state = Arc::new(Mutex::new(runtime));

        // Plain OS thread has no Tokio reactor; before the fix, tokio::spawn panicked here.
        let handle = std::thread::spawn(move || {
            schedule_clipboard_clear(Zeroizing::new("secret".to_string()), stale_token, state);
        });
        handle
            .join()
            .expect("schedule_clipboard_clear must not panic outside a Tokio runtime");
    }

    #[test]
    fn auto_lock_preference_persists_across_runtime_restart() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.lvault");
        #[cfg(unix)]
        let endpoint = IpcEndpoint::UnixSocket(dir.path().join("daemon.sock"));
        #[cfg(windows)]
        let endpoint = IpcEndpoint::WindowsNamedPipe(format!(
            r"\\.\pipe\local-vault-settings-test-{}",
            uuid::Uuid::new_v4()
        ));

        let mut first = VaultRuntime::with_paths(vault_path.clone(), endpoint.clone());
        assert_eq!(first.auto_lock_minutes, Some(5));
        first.auto_lock_minutes = Some(15);
        first.save_settings().unwrap();

        let second = VaultRuntime::with_paths(vault_path, endpoint);
        assert_eq!(second.auto_lock_minutes, Some(15));
    }

    #[test]
    fn corrupt_settings_json_falls_back_to_five_minutes() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.lvault");
        let settings_path = settings_path_for(&vault_path);
        #[cfg(unix)]
        let endpoint = IpcEndpoint::UnixSocket(dir.path().join("daemon.sock"));
        #[cfg(windows)]
        let endpoint = IpcEndpoint::WindowsNamedPipe(format!(
            r"\\.\pipe\local-vault-corrupt-settings-test-{}",
            uuid::Uuid::new_v4()
        ));

        // Corrupt JSON must fail safe to Some(5), not None (Never).
        fs::write(&settings_path, b"{ not valid json").unwrap();
        let corrupt = VaultRuntime::with_paths(vault_path.clone(), endpoint.clone());
        assert_eq!(corrupt.auto_lock_minutes, Some(5));

        // Explicit null must still be respected as disabled (None).
        fs::write(&settings_path, br#"{"auto_lock_minutes": null}"#).unwrap();
        let disabled = VaultRuntime::with_paths(vault_path, endpoint);
        assert_eq!(disabled.auto_lock_minutes, None);
    }
}
