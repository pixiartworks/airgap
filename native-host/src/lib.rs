pub mod error;
pub mod framing;
pub mod ipc;
pub mod manifest;
pub mod mock_daemon;
pub mod protocol;

use std::io::{Read, Write};

use crate::error::Result;
use crate::framing::{read_json_frame, write_json_frame};
use crate::ipc::{send_ipc_request, IpcEndpoint};
use crate::protocol::{IpcRequest, IpcResponse};

pub use error::NativeHostError;

/// Runs the Native Messaging stdio bridge loop, reading 32-bit length-prefixed JSON
/// requests from `reader`, forwarding them over `endpoint`, and writing framed responses
/// to `writer`. Diagnostics are never written to `writer`.
pub fn run_stdio_loop<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    endpoint: &IpcEndpoint,
) -> Result<()> {
    loop {
        let req: Option<IpcRequest> = match read_json_frame(reader) {
            Ok(Some(req)) => Some(req),
            Ok(None) => return Ok(()),
            Err(err) => {
                let err_resp = IpcResponse::err(None, err.to_string());
                write_json_frame(writer, &err_resp)?;
                continue;
            }
        };

        let Some(req) = req else {
            return Ok(());
        };
        let req_id = req.id.clone();

        let resp = match send_ipc_request(endpoint, &req) {
            Ok(resp) => resp,
            Err(err) => IpcResponse::err(req_id, err.to_string()),
        };

        write_json_frame(writer, &resp)?;
        drop(resp);
        drop(req);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    use core_crypto::{KdfParams, UnlockedVault};
    use tempfile::tempdir;
    use zeroize::Zeroizing;

    use crate::framing::{read_json_frame, write_json_frame};
    use crate::mock_daemon::MockDaemonServer;
    use crate::protocol::{IpcCommand, IpcResponseData, IPC_PROTOCOL_VERSION};

    #[test]
    fn end_to_end_stdio_bridge_with_mock_daemon() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("vault.db");
        let kdf = KdfParams {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        };
        let vault =
            UnlockedVault::create(&vault_path, Zeroizing::new("master-pw".to_string()), kdf)
                .unwrap();

        #[cfg(unix)]
        let endpoint = IpcEndpoint::UnixSocket(dir.path().join("ipc/daemon.sock"));
        #[cfg(windows)]
        let endpoint = IpcEndpoint::WindowsNamedPipe(format!(
            r"\\.\pipe\local-vault-test-{}",
            uuid::Uuid::new_v4()
        ));

        let server = MockDaemonServer::start(endpoint.clone(), vault).unwrap();

        let requests = vec![
            IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: Some("1".into()),
                command: IpcCommand::Ping,
            },
            IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: Some("2".into()),
                command: IpcCommand::SaveNewCredential {
                    title: "GitHub".into(),
                    url: "https://github.com/login".into(),
                    username: "alice".into(),
                    password: Zeroizing::new("gh-secret".into()),
                },
            },
            IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: Some("3".into()),
                command: IpcCommand::GetCredentialsForDomain {
                    url: "https://gist.github.com".into(),
                },
            },
            IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: Some("4".into()),
                command: IpcCommand::GetCredentialsForDomain {
                    url: "https://github.com.evil.com".into(),
                },
            },
            IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: Some("5".into()),
                command: IpcCommand::LockVault,
            },
            IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: Some("6".into()),
                command: IpcCommand::GetStatus,
            },
        ];

        let mut in_buf = Vec::new();
        for req in &requests {
            write_json_frame(&mut in_buf, req).unwrap();
        }

        let mut reader = Cursor::new(in_buf);
        let mut out_buf = Vec::new();
        run_stdio_loop(&mut reader, &mut out_buf, server.endpoint()).unwrap();

        let mut out_cursor = Cursor::new(out_buf);
        let mut responses = Vec::new();
        while let Some(resp) = read_json_frame::<_, IpcResponse>(&mut out_cursor).unwrap() {
            responses.push(resp);
        }

        assert_eq!(responses.len(), 6);
        assert!(matches!(responses[0].data, Some(IpcResponseData::Pong)));
        assert!(matches!(responses[1].data, Some(IpcResponseData::Saved { .. })));

        match &responses[2].data {
            Some(IpcResponseData::Credentials { domain, entries }) => {
                assert_eq!(domain, "github.com");
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].password.as_str(), "gh-secret");
            }
            other => panic!("unexpected response: {other:?}"),
        }

        match &responses[3].data {
            Some(IpcResponseData::Credentials { entries, .. }) => {
                assert!(entries.is_empty());
            }
            other => panic!("unexpected response: {other:?}"),
        }

        assert!(matches!(responses[4].data, Some(IpcResponseData::Locked)));
        assert!(matches!(
            responses[5].data,
            Some(IpcResponseData::Status {
                locked: true,
                entry_count: None
            })
        ));
    }
}
