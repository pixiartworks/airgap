use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use core_crypto::{crypto, KdfParams, NewVaultEntry, UnlockedVault, VaultError};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use native_host::manifest::{install_manifests, InstallOptions};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use tempfile::NamedTempFile;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::DesktopError;
use crate::state::{schedule_clipboard_clear, SharedVaultState, VaultStatus};

#[derive(Debug, Clone, Serialize)]
pub struct EntrySummary {
    pub id: String,
    pub title: String,
    pub url: Option<String>,
    pub domain: Option<String>,
    pub username: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryDetails {
    pub id: String,
    pub title: String,
    pub url: Option<String>,
    pub username: String,
    pub password: String,
    pub notes: Option<String>,
    pub totp_secret: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertEntryInput {
    pub id: Option<String>,
    pub title: String,
    pub url: Option<String>,
    pub username: String,
    pub password: String,
    pub notes: Option<String>,
    pub totp_secret: Option<String>,
}

fn emit_status(app: &AppHandle, status: VaultStatus) {
    let _ = app.emit("vault-state-changed", status);
}

#[tauri::command]
pub fn get_vault_status(state: State<'_, SharedVaultState>) -> Result<VaultStatus, DesktopError> {
    let guard = state
        .lock()
        .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
    Ok(guard.status())
}

#[tauri::command]
pub async fn create_vault(
    master_password: String,
    state: State<'_, SharedVaultState>,
    app: AppHandle,
) -> Result<VaultStatus, DesktopError> {
    let secret = Zeroizing::new(master_password);
    if secret.len() < 8 {
        return Err(DesktopError::InvalidInput(
            "master password must be at least 8 characters".to_string(),
        ));
    }

    let vault_path = {
        let guard = state
            .lock()
            .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
        if guard.vault_path.exists() {
            return Err(DesktopError::AlreadyInitialized(
                guard.vault_path.display().to_string(),
            ));
        }
        guard.vault_path.clone()
    };

    let vault = tauri::async_runtime::spawn_blocking(move || {
        UnlockedVault::create(&vault_path, secret, KdfParams::default())
    })
    .await
    .map_err(|e| DesktopError::InvalidInput(format!("create task failed: {e}")))??;

    let status = {
        let mut guard = state
            .lock()
            .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
        if guard.unlocked.is_some() {
            vault.lock();
            return Err(DesktopError::AlreadyInitialized(
                guard.vault_path.display().to_string(),
            ));
        }
        guard.unlocked = Some(vault);
        guard.touch();
        guard.status()
    };
    emit_status(&app, status.clone());
    Ok(status)
}

#[tauri::command]
pub async fn unlock_vault(
    master_password: String,
    state: State<'_, SharedVaultState>,
    app: AppHandle,
) -> Result<VaultStatus, DesktopError> {
    let secret = Zeroizing::new(master_password);

    let vault_path = {
        let guard = state
            .lock()
            .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
        if !guard.vault_path.exists() {
            return Err(DesktopError::NotInitialized);
        }
        guard.vault_path.clone()
    };

    let vault = tauri::async_runtime::spawn_blocking(move || {
        UnlockedVault::unlock(&vault_path, secret).map_err(|err| match err {
            VaultError::AuthenticationFailed => DesktopError::WrongPassword,
            other => DesktopError::Vault(other),
        })
    })
    .await
    .map_err(|e| DesktopError::InvalidInput(format!("unlock task failed: {e}")))??;

    let status = {
        let mut guard = state
            .lock()
            .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
        guard.unlocked = Some(vault);
        guard.touch();
        guard.status()
    };
    emit_status(&app, status.clone());
    Ok(status)
}

#[tauri::command]
pub fn lock_vault(
    state: State<'_, SharedVaultState>,
    app: AppHandle,
) -> Result<VaultStatus, DesktopError> {
    let mut guard = state
        .lock()
        .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
    guard.lock();
    let status = guard.status();
    drop(guard);
    emit_status(&app, status.clone());
    Ok(status)
}

#[tauri::command]
pub fn list_entries(
    query: Option<String>,
    state: State<'_, SharedVaultState>,
) -> Result<Vec<EntrySummary>, DesktopError> {
    let mut guard = state
        .lock()
        .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
    let Some(vault) = guard.unlocked.as_ref() else {
        return Err(DesktopError::VaultLocked);
    };

    let q = query.unwrap_or_default().trim().to_ascii_lowercase();
    let items = vault
        .list_entries()
        .iter()
        .filter(|e| {
            if q.is_empty() {
                return true;
            }
            e.title.to_ascii_lowercase().contains(&q)
                || e.username.to_ascii_lowercase().contains(&q)
                || e.domain
                    .as_deref()
                    .is_some_and(|d| d.to_ascii_lowercase().contains(&q))
                || e.url
                    .as_deref()
                    .is_some_and(|u| u.to_ascii_lowercase().contains(&q))
        })
        .map(|e| EntrySummary {
            id: e.id.to_string(),
            title: e.title.clone(),
            url: e.url.clone(),
            domain: e.domain.clone(),
            username: e.username.clone(),
            updated_at: e.updated_at,
        })
        .collect();

    guard.touch();
    Ok(items)
}

fn fetch_entry_details(state: &SharedVaultState, id: &str) -> Result<EntryDetails, DesktopError> {
    let uuid = Uuid::parse_str(id).map_err(|e| DesktopError::InvalidInput(e.to_string()))?;
    let mut guard = state
        .lock()
        .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
    let details = {
        let Some(vault) = guard.unlocked.as_ref() else {
            return Err(DesktopError::VaultLocked);
        };
        let entry = vault.get_entry(uuid)?;
        EntryDetails {
            id: entry.id.to_string(),
            title: entry.title.clone(),
            url: entry.url.clone(),
            username: entry.username.clone(),
            password: (*entry.password).clone(),
            notes: entry.notes.as_ref().map(|n| (**n).clone()),
            totp_secret: entry.totp_secret.as_ref().map(|t| (**t).clone()),
        }
    };
    guard.touch();
    Ok(details)
}

#[tauri::command]
pub fn get_entry_details(
    id: String,
    state: State<'_, SharedVaultState>,
) -> Result<EntryDetails, DesktopError> {
    fetch_entry_details(state.inner(), &id)
}

#[tauri::command]
pub fn reveal_password(
    id: String,
    state: State<'_, SharedVaultState>,
) -> Result<String, DesktopError> {
    let uuid = Uuid::parse_str(&id).map_err(|e| DesktopError::InvalidInput(e.to_string()))?;
    let mut guard = state
        .lock()
        .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
    let password = {
        let Some(vault) = guard.unlocked.as_ref() else {
            return Err(DesktopError::VaultLocked);
        };
        vault.get_entry(uuid)?.password.clone()
    };
    guard.touch();
    Ok((*password).clone())
}

#[tauri::command]
pub fn copy_password(
    id: String,
    state: State<'_, SharedVaultState>,
    app: AppHandle,
) -> Result<u64, DesktopError> {
    let uuid = Uuid::parse_str(&id).map_err(|e| DesktopError::InvalidInput(e.to_string()))?;
    let (password, token) = {
        let mut guard = state
            .lock()
            .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
        let password = {
            let Some(vault) = guard.unlocked.as_ref() else {
                return Err(DesktopError::VaultLocked);
            };
            vault.get_entry(uuid)?.password.clone()
        };
        guard.touch();
        let token = guard.next_clipboard_token();
        (password, token)
    };

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let _ = &app;
        let mut cb =
            arboard::Clipboard::new().map_err(|e| DesktopError::Clipboard(e.to_string()))?;
        cb.set_text(password.as_str())
            .map_err(|e| DesktopError::Clipboard(e.to_string()))?;

        schedule_clipboard_clear(password, token, state.inner().clone());
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        use tauri_plugin_clipboard_manager::ClipboardExt;
        app.clipboard()
            .write_text(password.as_str())
            .map_err(|e| DesktopError::Clipboard(e.to_string()))?;

        schedule_clipboard_clear(password, token, state.inner().clone(), app);
    }

    Ok(20)
}

#[tauri::command]
pub fn upsert_entry(
    entry: UpsertEntryInput,
    state: State<'_, SharedVaultState>,
    app: AppHandle,
) -> Result<String, DesktopError> {
    let new_entry = NewVaultEntry {
        title: entry.title,
        url: entry.url.filter(|u| !u.trim().is_empty()),
        username: entry.username,
        password: Zeroizing::new(entry.password),
        notes: entry.notes.filter(|n| !n.is_empty()).map(Zeroizing::new),
        totp_secret: entry
            .totp_secret
            .filter(|t| !t.trim().is_empty())
            .map(Zeroizing::new),
    };

    let mut guard = state
        .lock()
        .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
    let id = {
        let Some(vault) = guard.unlocked.as_mut() else {
            return Err(DesktopError::VaultLocked);
        };
        if let Some(existing_id) = entry.id.as_deref().filter(|s| !s.is_empty()) {
            let uuid = Uuid::parse_str(existing_id)
                .map_err(|e| DesktopError::InvalidInput(e.to_string()))?;
            vault.update_entry(uuid, new_entry)?;
            uuid
        } else {
            vault.add_entry(new_entry)?
        }
    };
    guard.touch();
    let status = guard.status();
    drop(guard);

    emit_status(&app, status);
    Ok(id.to_string())
}

#[tauri::command]
pub fn delete_entry(
    id: String,
    state: State<'_, SharedVaultState>,
    app: AppHandle,
) -> Result<(), DesktopError> {
    let uuid = Uuid::parse_str(&id).map_err(|e| DesktopError::InvalidInput(e.to_string()))?;
    let mut guard = state
        .lock()
        .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
    {
        let Some(vault) = guard.unlocked.as_mut() else {
            return Err(DesktopError::VaultLocked);
        };
        vault.delete_entry(uuid)?;
    }
    guard.touch();
    let status = guard.status();
    drop(guard);

    emit_status(&app, status);
    Ok(())
}

#[tauri::command]
pub async fn rotate_master_password(
    old_password: String,
    new_password: String,
    state: State<'_, SharedVaultState>,
) -> Result<(), DesktopError> {
    if new_password.len() < 8 {
        return Err(DesktopError::InvalidInput(
            "new master password must be at least 8 characters".to_string(),
        ));
    }

    let old_secret = Zeroizing::new(old_password);
    let new_secret = Zeroizing::new(new_password);

    let (vault_path, current_kdf) = {
        let guard = state
            .lock()
            .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
        let Some(vault) = guard.unlocked.as_ref() else {
            return Err(DesktopError::VaultLocked);
        };
        (guard.vault_path.clone(), vault.kdf_params())
    };

    // Run both verification Argon2id and new-key Argon2id off the mutex thread.
    let (new_salt, new_key) = tauri::async_runtime::spawn_blocking(move || -> Result<_, DesktopError> {
        let verified = UnlockedVault::unlock(&vault_path, old_secret).map_err(|err| match err {
            VaultError::AuthenticationFailed => DesktopError::WrongPassword,
            other => DesktopError::Vault(other),
        })?;
        verified.lock();

        let new_salt = crypto::generate_salt();
        let new_key = crypto::derive_key(new_secret.as_bytes(), &new_salt, &current_kdf)?;
        Ok((new_salt, new_key))
    })
    .await
    .map_err(|e| DesktopError::InvalidInput(format!("rotate task failed: {e}")))??;

    let mut guard = state
        .lock()
        .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
    let Some(vault) = guard.unlocked.as_mut() else {
        return Err(DesktopError::VaultLocked);
    };
    vault.rekey_with_derived(new_salt, current_kdf, new_key)?;
    guard.touch();
    Ok(())
}

fn export_backup_file(src: &Path, dest: &Path) -> Result<(), DesktopError> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut src_file = File::open(src)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    std::io::copy(&mut src_file, tmp.as_file_mut())?;
    tmp.as_file_mut().flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(dest).map_err(|e| DesktopError::Io(e.error))?;
    Ok(())
}

#[tauri::command]
pub fn export_encrypted_backup(
    dest_path: String,
    state: State<'_, SharedVaultState>,
) -> Result<(), DesktopError> {
    let src = {
        let mut guard = state
            .lock()
            .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
        if guard.unlocked.is_none() {
            return Err(DesktopError::VaultLocked);
        }
        let src = guard.vault_path.clone();
        guard.touch();
        src
    };

    export_backup_file(&src, Path::new(dest_path.trim()))
}

#[tauri::command]
pub async fn import_encrypted_backup(
    src_path: String,
    backup_password: String,
    state: State<'_, SharedVaultState>,
    app: AppHandle,
) -> Result<usize, DesktopError> {
    {
        let guard = state
            .lock()
            .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
        if guard.unlocked.is_none() {
            return Err(DesktopError::VaultLocked);
        }
    }

    let src = PathBuf::from(src_path.trim());
    let pw = Zeroizing::new(backup_password);
    let imported_entries: Vec<NewVaultEntry> =
        tauri::async_runtime::spawn_blocking(move || -> Result<_, DesktopError> {
            let backup_vault = UnlockedVault::unlock(&src, pw).map_err(|err| match err {
                VaultError::AuthenticationFailed => DesktopError::WrongPassword,
                other => DesktopError::Vault(other),
            })?;
            let entries = backup_vault
                .list_entries()
                .iter()
                .map(|e| NewVaultEntry {
                    title: e.title.clone(),
                    url: e.url.clone(),
                    username: e.username.clone(),
                    password: e.password.clone(),
                    notes: e.notes.clone(),
                    totp_secret: e.totp_secret.clone(),
                })
                .collect();
            backup_vault.lock();
            Ok(entries)
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("import task failed: {e}")))??;

    let count = imported_entries.len();
    let status = {
        let mut guard = state
            .lock()
            .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
        let Some(vault) = guard.unlocked.as_mut() else {
            return Err(DesktopError::VaultLocked);
        };
        vault.add_entries_batch(imported_entries)?;
        guard.touch();
        guard.status()
    };

    emit_status(&app, status);
    Ok(count)
}

#[tauri::command]
pub fn update_auto_lock(
    minutes: Option<u64>,
    state: State<'_, SharedVaultState>,
    app: AppHandle,
) -> Result<VaultStatus, DesktopError> {
    let mut guard = state
        .lock()
        .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
    guard.auto_lock_minutes = minutes;
    guard.save_settings()?;
    guard.touch();
    let status = guard.status();
    drop(guard);
    emit_status(&app, status.clone());
    Ok(status)
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tauri::command]
pub fn install_native_hosts(
    chrome_id: Option<String>,
    firefox_id: Option<String>,
) -> Result<Vec<String>, DesktopError> {
    let exe_dir = std::env::current_exe()?
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            DesktopError::InvalidInput("unable to resolve desktop executable directory".to_string())
        })?;
    let bin_name = if cfg!(windows) {
        "native-host.exe"
    } else {
        "native-host"
    };
    let host_executable = exe_dir.join(bin_name);
    if !host_executable.is_file() {
        return Err(DesktopError::InvalidInput(format!(
            "bundled sidecar binary not found at {}",
            host_executable.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&host_executable)?.permissions().mode();
        if mode & 0o111 == 0 {
            return Err(DesktopError::InvalidInput(format!(
                "bundled sidecar binary is not executable: {}",
                host_executable.display()
            )));
        }
    }

    let installed = install_manifests(&InstallOptions {
        chrome_extension_id: chrome_id.filter(|s| !s.trim().is_empty()),
        firefox_extension_id: firefox_id.filter(|s| !s.trim().is_empty()),
        host_executable,
        dry_run: false,
    })?;

    Ok(installed
        .into_iter()
        .map(|p| p.display().to_string())
        .collect())
}

#[cfg(all(test, not(any(target_os = "android", target_os = "ios"))))]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use native_host::ipc::IpcEndpoint;
    use tempfile::tempdir;

    use crate::state::VaultRuntime;

    #[test]
    fn get_entry_details_preserves_notes_and_totp_on_edit() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("vault.lvault");
        #[cfg(unix)]
        let endpoint = IpcEndpoint::UnixSocket(dir.path().join("daemon.sock"));
        #[cfg(windows)]
        let endpoint = IpcEndpoint::WindowsNamedPipe(format!(
            r"\\.\pipe\local-vault-cmd-test-{}",
            uuid::Uuid::new_v4()
        ));

        let mut runtime = VaultRuntime::with_paths(vault_path, endpoint);
        runtime
            .create(Zeroizing::new("test-master-pw-123".to_string()))
            .unwrap();
        let id = runtime
            .unlocked
            .as_mut()
            .unwrap()
            .add_entry(NewVaultEntry {
                title: "GitHub".to_string(),
                url: Some("https://github.com".to_string()),
                username: "alice".to_string(),
                password: Zeroizing::new("old-pass".to_string()),
                notes: Some(Zeroizing::new("recovery-code-123".to_string())),
                totp_secret: Some(Zeroizing::new("JBSWY3DPEHPK3PXP".to_string())),
            })
            .unwrap();
        let state = Arc::new(Mutex::new(runtime));

        let details = fetch_entry_details(&state, &id.to_string()).unwrap();
        assert_eq!(details.password, "old-pass");
        assert_eq!(details.notes.as_deref(), Some("recovery-code-123"));
        assert_eq!(details.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));

        // Simulate editing only the password using fields returned by get_entry_details.
        {
            let mut guard = state.lock().unwrap();
            let vault = guard.unlocked.as_mut().unwrap();
            vault
                .update_entry(
                    id,
                    NewVaultEntry {
                        title: details.title,
                        url: details.url,
                        username: details.username,
                        password: Zeroizing::new("new-pass".to_string()),
                        notes: details.notes.map(Zeroizing::new),
                        totp_secret: details.totp_secret.map(Zeroizing::new),
                    },
                )
                .unwrap();
        }

        let after = fetch_entry_details(&state, &id.to_string()).unwrap();
        assert_eq!(after.password, "new-pass");
        assert_eq!(after.notes.as_deref(), Some("recovery-code-123"));
        assert_eq!(after.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
    }

    #[cfg(unix)]
    #[test]
    fn export_backup_sets_0600_permissions_and_leaves_no_tmp() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let src = dir.path().join("source.lvault");
        let dest = dir.path().join("exported.lvault");
        fs::write(&src, b"encrypted-bytes").unwrap();

        export_backup_file(&src, &dest).unwrap();

        assert_eq!(fs::read(&dest).unwrap(), b"encrypted-bytes");
        let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!dest.with_extension("lvault.tmp").exists());
    }
}
