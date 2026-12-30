use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::thread;

use core_crypto::NewVaultEntry;
use native_host::ipc::IpcListener;
use native_host::protocol::{IpcCommand, IpcCredential, IpcRequest, IpcResponse, IpcResponseData};
use tauri::Emitter;

use crate::error::DesktopError;
use crate::state::SharedVaultState;

/// Handles a single `IpcRequest` against `SharedVaultState`, optionally emitting
/// Tauri UI events when state mutates.
pub fn handle_ipc_request(
    state: &SharedVaultState,
    req: IpcRequest,
    app_handle: Option<&tauri::AppHandle>,
) -> IpcResponse {
    let req_id = req.id.clone();
    let mut guard = match state.lock() {
        Ok(g) => g,
        Err(_) => return IpcResponse::err(req_id, "vault runtime lock poisoned"),
    };

    match &req.command {
        IpcCommand::Ping => IpcResponse::success(req_id, IpcResponseData::Pong),
        IpcCommand::GetStatus => {
            let data = match guard.unlocked.as_ref() {
                Some(vault) => IpcResponseData::Status {
                    locked: false,
                    entry_count: Some(vault.list_entries().len()),
                },
                None => IpcResponseData::Status {
                    locked: true,
                    entry_count: None,
                },
            };
            IpcResponse::success(req_id, data)
        }
        IpcCommand::GetCredentialsForDomain { url } => {
            let Some(vault) = guard.unlocked.as_ref() else {
                return IpcResponse::err(req_id, "vault is locked");
            };
            let normalized = match core_crypto::domain::normalize_domain(url) {
                Ok(d) => d,
                Err(e) => return IpcResponse::err(req_id, e.to_string()),
            };
            let entries = vault
                .find_by_domain(url)
                .into_iter()
                .map(|e| IpcCredential {
                    id: e.id,
                    title: e.title.clone(),
                    username: e.username.clone(),
                    password: e.password.clone(),
                    totp_secret: e.totp_secret.clone(),
                })
                .collect();
            guard.touch();
            IpcResponse::success(
                req_id,
                IpcResponseData::Credentials {
                    domain: normalized,
                    entries,
                },
            )
        }
        IpcCommand::SaveNewCredential {
            title,
            url,
            username,
            password,
        } => {
            let Some(vault) = guard.unlocked.as_mut() else {
                return IpcResponse::err(req_id, "vault is locked");
            };
            let new_entry = NewVaultEntry {
                title: title.clone(),
                url: Some(url.clone()),
                username: username.clone(),
                password: password.clone(),
                notes: None,
                totp_secret: None,
            };
            match vault.add_entry(new_entry) {
                Ok(id) => {
                    guard.touch();
                    let status = guard.status();
                    drop(guard);
                    if let Some(app) = app_handle {
                        let _ = app.emit("credential-saved", id.to_string());
                        let _ = app.emit("vault-state-changed", status);
                    }
                    IpcResponse::success(req_id, IpcResponseData::Saved { id })
                }
                Err(e) => IpcResponse::err(req_id, e.to_string()),
            }
        }
        IpcCommand::LockVault => {
            let was_unlocked = guard.lock();
            let status = guard.status();
            drop(guard);
            if was_unlocked {
                if let Some(app) = app_handle {
                    let _ = app.emit("vault-state-changed", status);
                }
            }
            IpcResponse::success(req_id, IpcResponseData::Locked)
        }
    }
}

/// Binds the cross-OS `IpcListener` on `state`'s endpoint and spawns the background
/// listener thread. Returns a shutdown flag.
pub fn spawn_ipc_server(
    state: SharedVaultState,
    app_handle: Option<tauri::AppHandle>,
) -> Result<Arc<AtomicBool>, DesktopError> {
    let endpoint = {
        let guard = state
            .lock()
            .map_err(|_| DesktopError::InvalidInput("state lock poisoned".to_string()))?;
        guard.socket_endpoint.clone()
    };

    let listener = IpcListener::bind(&endpoint)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);

    thread::spawn(move || {
        let _ = listener.serve_until(&shutdown_clone, |req| {
            handle_ipc_request(&state, req, app_handle.as_ref())
        });
    });

    Ok(shutdown)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::sync::atomic::Ordering;

    use native_host::ipc::{send_ipc_request, IpcEndpoint};
    use native_host::protocol::IPC_PROTOCOL_VERSION;
    use tempfile::tempdir;
    use zeroize::Zeroizing;

    use crate::state::VaultRuntime;

    #[test]
    fn desktop_ipc_server_handles_lock_unlock_and_domain_queries() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("vault.lvault");
        #[cfg(unix)]
        let endpoint = IpcEndpoint::UnixSocket(dir.path().join("ipc/daemon.sock"));
        #[cfg(windows)]
        let endpoint = IpcEndpoint::WindowsNamedPipe(format!(
            r"\\.\pipe\local-vault-desktop-test-{}",
            uuid::Uuid::new_v4()
        ));

        let mut runtime = VaultRuntime::with_paths(vault_path, endpoint.clone());
        runtime
            .create(Zeroizing::new("test-master-pw-123".to_string()))
            .unwrap();
        let state = Arc::new(Mutex::new(runtime));

        let shutdown = spawn_ipc_server(Arc::clone(&state), None).unwrap();

        // 1. Save credential via IPC while unlocked
        let save_resp = send_ipc_request(
            &endpoint,
            &IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: Some("save-1".into()),
                command: IpcCommand::SaveNewCredential {
                    title: "GitHub".into(),
                    url: "https://github.com/login".into(),
                    username: "alice".into(),
                    password: Zeroizing::new("super-secret".into()),
                },
            },
        )
        .unwrap();
        assert!(save_resp.ok);

        // 2. Query matching subdomain
        let get_resp = send_ipc_request(
            &endpoint,
            &IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: Some("get-1".into()),
                command: IpcCommand::GetCredentialsForDomain {
                    url: "https://gist.github.com".into(),
                },
            },
        )
        .unwrap();
        assert!(get_resp.ok);
        match &get_resp.data {
            Some(IpcResponseData::Credentials { domain, entries }) => {
                assert_eq!(domain, "github.com");
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].password.as_str(), "super-secret");
            }
            other => panic!("unexpected data: {other:?}"),
        }

        // 3. Lock via IPC and verify subsequent GetCredentialsForDomain is rejected
        let lock_resp = send_ipc_request(
            &endpoint,
            &IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: Some("lock-1".into()),
                command: IpcCommand::LockVault,
            },
        )
        .unwrap();
        assert!(lock_resp.ok);

        let locked_get = send_ipc_request(
            &endpoint,
            &IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: Some("get-2".into()),
                command: IpcCommand::GetCredentialsForDomain {
                    url: "https://github.com".into(),
                },
            },
        )
        .unwrap();
        assert!(!locked_get.ok);

        // Clean shutdown
        shutdown.store(true, Ordering::Release);
        let _ = send_ipc_request(
            &endpoint,
            &IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: None,
                command: IpcCommand::Ping,
            },
        );
    }
}
