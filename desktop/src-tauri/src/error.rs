use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DesktopError {
    #[error("vault is locked")]
    VaultLocked,

    #[error("vault is already initialized at {0}")]
    AlreadyInitialized(String),

    #[error("vault is not initialized")]
    NotInitialized,

    #[error("invalid master password")]
    WrongPassword,

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("clipboard error: {0}")]
    Clipboard(String),

    #[error("vault error: {0}")]
    Vault(#[from] core_crypto::VaultError),

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[error("native host error: {0}")]
    NativeHost(#[from] native_host::NativeHostError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("tauri error: {0}")]
    Tauri(#[from] tauri::Error),
}

impl Serialize for DesktopError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}
