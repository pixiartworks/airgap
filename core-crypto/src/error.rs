use thiserror::Error;

/// Errors returned by `core-crypto` operations.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault file already exists at {0}")]
    AlreadyExists(String),

    #[error("vault file not found at {0}")]
    NotFound(String),

    #[error("invalid vault format: {0}")]
    InvalidFormat(String),

    #[error("unsupported vault version: {0}")]
    UnsupportedVersion(u16),

    #[error("invalid master password or corrupted vault (authentication failed)")]
    AuthenticationFailed,

    #[error("key derivation failed: {0}")]
    KdfError(String),

    #[error("encryption failed")]
    EncryptionFailed,

    #[error("entry not found: {0}")]
    EntryNotFound(uuid::Uuid),

    #[error("invalid domain or URL: {0}")]
    InvalidDomain(String),

    #[error("atomic save verification failed: {0}")]
    IntegrityCheckFailed(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, VaultError>;
