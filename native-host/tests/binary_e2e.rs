use std::io::Cursor;
use std::process::{Command, Stdio};

use core_crypto::{KdfParams, UnlockedVault};
use native_host::framing::{read_json_frame, write_json_frame};
use native_host::ipc::IpcEndpoint;
use native_host::mock_daemon::MockDaemonServer;
use native_host::protocol::{IpcCommand, IpcRequest, IpcResponse, IpcResponseData, IPC_PROTOCOL_VERSION};
use tempfile::tempdir;
use zeroize::Zeroizing;

#[test]
fn compiled_native_host_binary_bridges_stdio_to_live_ipc_server() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.lvault");
    let kdf = KdfParams {
        memory_kib: 1024,
        iterations: 1,
        parallelism: 1,
    };
    let vault =
        UnlockedVault::create(&vault_path, Zeroizing::new("e2e-master-pw".to_string()), kdf)
            .unwrap();

    #[cfg(unix)]
    let (endpoint, endpoint_env) = {
        let sock = dir.path().join("ipc/daemon.sock");
        let env_str = sock.to_string_lossy().into_owned();
        (IpcEndpoint::UnixSocket(sock), env_str)
    };
    #[cfg(windows)]
    let (endpoint, endpoint_env) = {
        let pipe = format!(r"\\.\pipe\local-vault-e2e-{}", uuid::Uuid::new_v4());
        (IpcEndpoint::WindowsNamedPipe(pipe.clone()), pipe)
    };

    let _server = MockDaemonServer::start(endpoint, vault).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_native-host"))
        .env("LOCAL_VAULT_IPC_ENDPOINT", &endpoint_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn native-host binary");

    let mut stdin_buf = Vec::new();
    let requests = vec![
        IpcRequest {
            version: IPC_PROTOCOL_VERSION,
            id: Some("1".into()),
            command: IpcCommand::Ping,
        },
        IpcRequest {
            version: IPC_PROTOCOL_VERSION,
            id: Some("2".into()),
            command: IpcCommand::GetStatus,
        },
        IpcRequest {
            version: IPC_PROTOCOL_VERSION,
            id: Some("3".into()),
            command: IpcCommand::SaveNewCredential {
                title: "GitHub".into(),
                url: "https://github.com/login".into(),
                username: "alice".into(),
                password: Zeroizing::new("e2e-secret".into()),
            },
        },
        IpcRequest {
            version: IPC_PROTOCOL_VERSION,
            id: Some("4".into()),
            command: IpcCommand::GetCredentialsForDomain {
                url: "https://gist.github.com".into(),
            },
        },
        IpcRequest {
            version: IPC_PROTOCOL_VERSION,
            id: Some("5".into()),
            command: IpcCommand::LockVault,
        },
    ];
    for req in &requests {
        write_json_frame(&mut stdin_buf, req).unwrap();
    }

    {
        use std::io::Write;
        let mut child_stdin = child.stdin.take().unwrap();
        child_stdin.write_all(&stdin_buf).unwrap();
        child_stdin.flush().unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "native-host exited with {:?}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let mut cursor = Cursor::new(output.stdout);
    let mut responses = Vec::new();
    while let Some(resp) = read_json_frame::<_, IpcResponse>(&mut cursor).unwrap() {
        responses.push(resp);
    }

    assert_eq!(responses.len(), 5);
    assert!(matches!(responses[0].data, Some(IpcResponseData::Pong)));
    assert!(matches!(
        responses[1].data,
        Some(IpcResponseData::Status {
            locked: false,
            entry_count: Some(0)
        })
    ));
    assert!(matches!(responses[2].data, Some(IpcResponseData::Saved { .. })));
    match &responses[3].data {
        Some(IpcResponseData::Credentials { domain, entries }) => {
            assert_eq!(domain, "github.com");
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].password.as_str(), "e2e-secret");
        }
        other => panic!("unexpected response: {other:?}"),
    }
    assert!(matches!(responses[4].data, Some(IpcResponseData::Locked)));
}
