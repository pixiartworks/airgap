use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use core_crypto::{NewVaultEntry, UnlockedVault};

use crate::error::Result;
use crate::ipc::{send_ipc_request, IpcEndpoint, IpcListener};
use crate::protocol::{
    IpcCommand, IpcCredential, IpcRequest, IpcResponse, IpcResponseData, IPC_PROTOCOL_VERSION,
};

/// Lightweight in-process daemon backed by `core_crypto::UnlockedVault` for e2e testing.
pub struct MockDaemonServer {
    endpoint: IpcEndpoint,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockDaemonServer {
    /// Starts a background IPC server thread bound to `endpoint`.
    pub fn start(endpoint: IpcEndpoint, vault: UnlockedVault) -> Result<Self> {
        let listener = IpcListener::bind(&endpoint)?;
        let state = Arc::new(Mutex::new(Some(vault)));
        let shutdown = Arc::new(AtomicBool::new(false));

        let shutdown_clone = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            let _ = listener.serve_until(&shutdown_clone, |req| handle_request(&state, req));
        });

        Ok(Self {
            endpoint,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn endpoint(&self) -> &IpcEndpoint {
        &self.endpoint
    }
}

impl Drop for MockDaemonServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        // Poke the listener with a Ping so a blocking accept() wakes up cleanly.
        let _ = send_ipc_request(
            &self.endpoint,
            &IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: None,
                command: IpcCommand::Ping,
            },
        );
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_request(state: &Mutex<Option<UnlockedVault>>, req: IpcRequest) -> IpcResponse {
    let req_id = req.id.clone();
    let mut guard = match state.lock() {
        Ok(g) => g,
        Err(_) => return IpcResponse::err(req_id, "daemon state lock poisoned"),
    };

    match &req.command {
        IpcCommand::Ping => IpcResponse::success(req_id, IpcResponseData::Pong),
        IpcCommand::GetStatus => {
            let data = match guard.as_ref() {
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
            let Some(vault) = guard.as_ref() else {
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
            let Some(vault) = guard.as_mut() else {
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
                Ok(id) => IpcResponse::success(req_id, IpcResponseData::Saved { id }),
                Err(e) => IpcResponse::err(req_id, e.to_string()),
            }
        }
        IpcCommand::LockVault => {
            if let Some(vault) = guard.take() {
                vault.lock();
            }
            IpcResponse::success(req_id, IpcResponseData::Locked)
        }
    }
}
