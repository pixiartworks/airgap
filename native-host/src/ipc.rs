use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::{NativeHostError, Result};
use crate::framing::{read_json_frame, write_json_frame};
use crate::protocol::{IpcRequest, IpcResponse, IPC_PROTOCOL_VERSION};

/// Cross-OS same-user local IPC endpoint.
#[derive(Debug, Clone)]
pub enum IpcEndpoint {
    UnixSocket(PathBuf),
    WindowsNamedPipe(String),
}

impl IpcEndpoint {
    pub fn display_label(&self) -> String {
        match self {
            Self::UnixSocket(path) => path.display().to_string(),
            Self::WindowsNamedPipe(pipe) => pipe.clone(),
        }
    }
}

/// Resolves the default user-private IPC endpoint for the current operating system,
/// or uses `LOCAL_VAULT_IPC_ENDPOINT` when overridden (e.g. for isolated integration tests).
pub fn default_ipc_endpoint() -> Result<IpcEndpoint> {
    if let Ok(override_val) = std::env::var("LOCAL_VAULT_IPC_ENDPOINT") {
        let trimmed = override_val.trim();
        if !trimmed.is_empty() {
            #[cfg(unix)]
            return Ok(IpcEndpoint::UnixSocket(PathBuf::from(trimmed)));
            #[cfg(windows)]
            return Ok(IpcEndpoint::WindowsNamedPipe(trimmed.to_string()));
        }
    }

    #[cfg(target_os = "linux")]
    {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .or_else(dirs::data_local_dir)
            .ok_or_else(|| {
                NativeHostError::DaemonUnavailable(
                    "unable to resolve XDG_RUNTIME_DIR or local data directory".to_string(),
                )
            })?;
        Ok(IpcEndpoint::UnixSocket(
            base.join("local-vault").join("daemon.sock"),
        ))
    }

    #[cfg(target_os = "macos")]
    {
        let base = dirs::data_dir().ok_or_else(|| {
            NativeHostError::DaemonUnavailable(
                "unable to resolve macOS Application Support directory".to_string(),
            )
        })?;
        Ok(IpcEndpoint::UnixSocket(
            base.join("local-vault").join("daemon.sock"),
        ))
    }

    #[cfg(target_os = "windows")]
    {
        Ok(IpcEndpoint::WindowsNamedPipe(
            r"\\.\pipe\local-vault-ipc".to_string(),
        ))
    }
}

/// Connects to the local daemon, sends `request`, and reads the framed `IpcResponse`.
pub fn send_ipc_request(endpoint: &IpcEndpoint, request: &IpcRequest) -> Result<IpcResponse> {
    if request.version != IPC_PROTOCOL_VERSION {
        return Err(NativeHostError::UnsupportedProtocolVersion(request.version));
    }

    #[cfg(unix)]
    {
        let IpcEndpoint::UnixSocket(path) = endpoint else {
            return Err(NativeHostError::DaemonUnavailable(
                "Windows Named Pipe endpoint is unsupported on Unix".to_string(),
            ));
        };
        let mut stream = std::os::unix::net::UnixStream::connect(path)
            .map_err(|e| NativeHostError::DaemonUnavailable(format!("{}: {e}", path.display())))?;
        write_json_frame(&mut stream, request)?;
        let resp: IpcResponse = read_json_frame(&mut stream)?.ok_or_else(|| {
            NativeHostError::DaemonUnavailable("daemon closed connection without response".into())
        })?;
        Ok(resp)
    }

    #[cfg(windows)]
    {
        let IpcEndpoint::WindowsNamedPipe(pipe_name) = endpoint else {
            return Err(NativeHostError::DaemonUnavailable(
                "Unix socket endpoint is unsupported on Windows".to_string(),
            ));
        };
        const ERROR_PIPE_BUSY: i32 = 231;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut file = loop {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(pipe_name)
            {
                Ok(f) => break f,
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY)
                    && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(e) => {
                    return Err(NativeHostError::DaemonUnavailable(format!(
                        "{pipe_name}: {e}"
                    )));
                }
            }
        };
        write_json_frame(&mut file, request)?;
        let resp: IpcResponse = read_json_frame(&mut file)?.ok_or_else(|| {
            NativeHostError::DaemonUnavailable("daemon closed pipe without response".into())
        })?;
        Ok(resp)
    }
}

/// Cross-OS same-user local IPC listener shared by `mock_daemon` and the Phase 3 Tauri daemon.
pub struct IpcListener {
    #[cfg(unix)]
    inner: unix_impl::UnixIpcListener,
    #[cfg(windows)]
    inner: windows_impl::WindowsPipeListener,
}

impl IpcListener {
    /// Binds a new same-user-only IPC listener at `endpoint`.
    pub fn bind(endpoint: &IpcEndpoint) -> Result<Self> {
        #[cfg(unix)]
        {
            let IpcEndpoint::UnixSocket(path) = endpoint else {
                return Err(NativeHostError::DaemonUnavailable(
                    "Windows Named Pipe endpoint is unsupported on Unix".to_string(),
                ));
            };
            Ok(Self {
                inner: unix_impl::UnixIpcListener::bind(path)?,
            })
        }

        #[cfg(windows)]
        {
            let IpcEndpoint::WindowsNamedPipe(pipe_name) = endpoint else {
                return Err(NativeHostError::DaemonUnavailable(
                    "Unix socket endpoint is unsupported on Windows".to_string(),
                ));
            };
            Ok(Self {
                inner: windows_impl::WindowsPipeListener::bind(pipe_name)?,
            })
        }
    }

    /// Accepts one incoming connection, reads a framed `IpcRequest`, invokes `handler`,
    /// and writes the framed `IpcResponse`.
    pub fn serve_next<F>(&self, handler: &F) -> Result<()>
    where
        F: Fn(IpcRequest) -> IpcResponse,
    {
        self.inner.serve_next(handler)
    }

    /// Runs `serve_next` in a loop until `shutdown` becomes `true`.
    /// Transient client-level errors (timeouts, disconnects, broken pipes) are ignored
    /// so a stalled or misbehaving client cannot terminate the listener thread.
    pub fn serve_until<F>(&self, shutdown: &AtomicBool, handler: F) -> Result<()>
    where
        F: Fn(IpcRequest) -> IpcResponse,
    {
        while !shutdown.load(Ordering::Acquire) {
            if let Err(err) = self.serve_next(&handler) {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                if is_transient_client_error(&err) {
                    #[cfg(debug_assertions)]
                    eprintln!("native-host IPC client error (continuing): {err}");
                    continue;
                }
                return Err(err);
            }
        }
        Ok(())
    }
}

fn is_transient_client_error(err: &NativeHostError) -> bool {
    match err {
        NativeHostError::Io(io_err) => matches!(
            io_err.kind(),
            std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
        ),
        NativeHostError::InvalidFrame(_)
        | NativeHostError::PayloadTooLarge(_)
        | NativeHostError::Json(_) => true,
        _ => false,
    }
}

#[cfg(unix)]
mod unix_impl {
    use std::fs;
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use crate::error::{NativeHostError, Result};
    use crate::framing::{read_json_frame, write_json_frame};
    use crate::protocol::{IpcRequest, IpcResponse, IPC_PROTOCOL_VERSION};

    const DEFAULT_CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(5);

    pub struct UnixIpcListener {
        path: PathBuf,
        listener: UnixListener,
        client_timeout: Duration,
    }

    impl UnixIpcListener {
        pub fn bind(path: &Path) -> Result<Self> {
            Self::bind_with_timeout(path, DEFAULT_CLIENT_IO_TIMEOUT)
        }

        pub fn bind_with_timeout(path: &Path, client_timeout: Duration) -> Result<Self> {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;

            // Anti-symlink & stale socket guard: only remove an existing path if it is a socket.
            match fs::symlink_metadata(path) {
                Ok(meta) => {
                    if !meta.file_type().is_socket() {
                        return Err(NativeHostError::UnsafeIpcPath(
                            path.display().to_string(),
                            "refusing to unlink non-socket path".to_string(),
                        ));
                    }
                    fs::remove_file(path)?;
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(NativeHostError::Io(err)),
            }

            let listener = UnixListener::bind(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;

            Ok(Self {
                path: path.to_path_buf(),
                listener,
                client_timeout,
            })
        }

        pub fn serve_next<F>(&self, handler: &F) -> Result<()>
        where
            F: Fn(IpcRequest) -> IpcResponse,
        {
            let (mut stream, _) = self.listener.accept()?;
            let _ = stream.set_read_timeout(Some(self.client_timeout));
            let _ = stream.set_write_timeout(Some(self.client_timeout));
            let req: Option<IpcRequest> = read_json_frame(&mut stream)?;
            let Some(req) = req else {
                return Ok(());
            };

            let resp = if req.version != IPC_PROTOCOL_VERSION {
                IpcResponse::err(
                    req.id.clone(),
                    format!("unsupported protocol version {}", req.version),
                )
            } else {
                handler(req)
            };

            write_json_frame(&mut stream, &resp)?;
            Ok(())
        }
    }

    impl Drop for UnixIpcListener {
        fn drop(&mut self) {
            if let Ok(meta) = fs::symlink_metadata(&self.path) {
                if meta.file_type().is_socket() {
                    let _ = fs::remove_file(&self.path);
                }
            }
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::mem::ManuallyDrop;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FlushFileBuffers, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use crate::error::{NativeHostError, Result};
    use crate::framing::{read_json_frame, write_json_frame, MAX_MESSAGE_BYTES};
    use crate::protocol::{IpcRequest, IpcResponse, IPC_PROTOCOL_VERSION};

    pub struct WindowsPipeListener {
        handle: HANDLE,
    }

    // Named pipe handle is owned uniquely and only used sequentially by the listener thread.
    unsafe impl Send for WindowsPipeListener {}

    impl WindowsPipeListener {
        pub fn bind(pipe_name: &str) -> Result<Self> {
            let pipe_name_utf16: Vec<u16> =
                OsStr::new(pipe_name).encode_wide().chain(Some(0)).collect();
            let user_sid = current_user_sid_string()?;
            let sddl = format!("D:(A;;GA;;;{user_sid})");
            let sddl_utf16: Vec<u16> = OsStr::new(&sddl).encode_wide().chain(Some(0)).collect();

            let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_utf16.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(NativeHostError::Io(std::io::Error::last_os_error()));
            }

            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };

            let handle: HANDLE = unsafe {
                CreateNamedPipeW(
                    pipe_name_utf16.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    MAX_MESSAGE_BYTES as u32,
                    MAX_MESSAGE_BYTES as u32,
                    0,
                    &mut sa,
                )
            };

            unsafe { LocalFree(sd as _) };

            if handle == INVALID_HANDLE_VALUE {
                return Err(NativeHostError::Io(std::io::Error::last_os_error()));
            }

            Ok(Self { handle })
        }

        pub fn serve_next<F>(&self, handler: &F) -> Result<()>
        where
            F: Fn(IpcRequest) -> IpcResponse,
        {
            let connected = unsafe { ConnectNamedPipe(self.handle, ptr::null_mut()) };
            if connected == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
                return Err(NativeHostError::Io(std::io::Error::last_os_error()));
            }

            // Wrap in ManuallyDrop so the underlying pipe handle stays alive across requests.
            let mut file = ManuallyDrop::new(unsafe { File::from_raw_handle(self.handle as _) });
            let res = (|| -> Result<()> {
                let req: Option<IpcRequest> = read_json_frame(&mut *file)?;
                let Some(req) = req else {
                    return Ok(());
                };
                let resp = if req.version != IPC_PROTOCOL_VERSION {
                    IpcResponse::err(
                        req.id.clone(),
                        format!("unsupported protocol version {}", req.version),
                    )
                } else {
                    handler(req)
                };
                write_json_frame(&mut *file, &resp)?;
                Ok(())
            })();

            unsafe {
                let _ = FlushFileBuffers(self.handle);
                let _ = DisconnectNamedPipe(self.handle);
            }
            res
        }
    }

    impl Drop for WindowsPipeListener {
        fn drop(&mut self) {
            if self.handle != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(self.handle) };
            }
        }
    }

    fn current_user_sid_string() -> Result<String> {
        let mut token: HANDLE = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(NativeHostError::Io(std::io::Error::last_os_error()));
        }

        let mut needed: u32 = 0;
        unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr() as *mut _,
                needed,
                &mut needed,
            )
        };
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return Err(NativeHostError::Io(std::io::Error::last_os_error()));
        }

        let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut sid_ptr: *mut u16 = ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_ptr) } == 0 {
            return Err(NativeHostError::Io(std::io::Error::last_os_error()));
        }

        let len = (0..).take_while(|&i| unsafe { *sid_ptr.add(i) } != 0).count();
        let slice = unsafe { std::slice::from_raw_parts(sid_ptr, len) };
        let sid_str = String::from_utf16_lossy(slice);
        unsafe { LocalFree(sid_ptr as _) };
        Ok(sid_str)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use tempfile::tempdir;

    #[test]
    fn refuses_to_unlink_symlink_or_regular_file_at_socket_path() {
        let dir = tempdir().unwrap();
        let regular = dir.path().join("not_a_socket.sock");
        fs::write(&regular, b"keep-me").unwrap();

        let err = IpcListener::bind(&IpcEndpoint::UnixSocket(regular.clone()))
            .err()
            .unwrap();
        assert!(matches!(err, NativeHostError::UnsafeIpcPath(_, _)));
        assert!(regular.exists());

        let link = dir.path().join("link.sock");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        let err2 = IpcListener::bind(&IpcEndpoint::UnixSocket(link.clone()))
            .err()
            .unwrap();
        assert!(matches!(err2, NativeHostError::UnsafeIpcPath(_, _)));
    }

    #[test]
    fn enforces_0700_dir_and_0600_socket_permissions() {
        let dir = tempdir().unwrap();
        let sock_dir = dir.path().join("runtime");
        let sock_path = sock_dir.join("daemon.sock");
        let endpoint = IpcEndpoint::UnixSocket(sock_path.clone());

        let listener = IpcListener::bind(&endpoint).unwrap();
        let dir_mode = fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
        let sock_mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);

        // Dropping listener cleans up socket; stale socket rebind also succeeds
        drop(listener);
        assert!(!sock_path.exists());

        // Simulate stale socket left behind after crash
        let _stale = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        drop(_stale);
        assert!(sock_path.exists());
        let rebound = IpcListener::bind(&endpoint).unwrap();
        assert!(UnixStream::connect(&sock_path).is_ok());
        drop(rebound);
    }

    #[test]
    fn stalled_client_times_out_without_killing_listener() {
        use std::sync::Arc;
        use std::time::Duration;
        use crate::protocol::{IpcCommand, IpcResponseData};

        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("timeout.sock");
        let listener = IpcListener {
            inner: unix_impl::UnixIpcListener::bind_with_timeout(
                &sock_path,
                Duration::from_millis(150),
            )
            .unwrap(),
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_thread = Arc::clone(&shutdown);
        let handle = std::thread::spawn(move || {
            listener
                .serve_until(&shutdown_thread, |req| {
                    IpcResponse::success(req.id.clone(), IpcResponseData::Pong)
                })
                .unwrap();
        });

        // Connect and stall without sending any bytes.
        let stalled = UnixStream::connect(&sock_path).unwrap();
        std::thread::sleep(Duration::from_millis(260));
        drop(stalled);

        // A healthy client after the stalled client must still receive Pong.
        let resp = send_ipc_request(
            &IpcEndpoint::UnixSocket(sock_path.clone()),
            &IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: Some("after-stall".into()),
                command: IpcCommand::Ping,
            },
        )
        .unwrap();
        assert!(matches!(resp.data, Some(IpcResponseData::Pong)));

        shutdown.store(true, Ordering::Release);
        let _ = send_ipc_request(
            &IpcEndpoint::UnixSocket(sock_path),
            &IpcRequest {
                version: IPC_PROTOCOL_VERSION,
                id: None,
                command: IpcCommand::Ping,
            },
        );
        handle.join().unwrap();
    }
}
