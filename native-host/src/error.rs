use thiserror::Error;

/// Errors returned by the `native-host` bridge, IPC transport, and manifest installer.
#[derive(Debug, Error)]
pub enum NativeHostError {
    #[error("payload size {0} bytes exceeds maximum allowed 1048576 bytes")]
    PayloadTooLarge(usize),

    #[error("invalid native messaging frame: {0}")]
    InvalidFrame(String),

    #[error("unsupported IPC protocol version: {0}")]
    UnsupportedProtocolVersion(u32),

    #[error("daemon is not running or unreachable at {0}")]
    DaemonUnavailable(String),

    #[error("unsafe IPC path {0}: {1}")]
    UnsafeIpcPath(String, String),

    #[error("manifest installation failed: {0}")]
    InstallError(String),

    #[error("invalid CLI arguments: {0}")]
    CliError(String),

    #[error("vault error: {0}")]
    Vault(#[from] core_crypto::VaultError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, NativeHostError>;
