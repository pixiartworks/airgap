use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Current IPC & Native Messaging protocol version.
pub const IPC_PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IpcRequest {
    pub version: u32,
    pub id: Option<String>,
    pub command: IpcCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcCommand {
    Ping,
    GetStatus,
    GetCredentialsForDomain {
        url: String,
    },
    SaveNewCredential {
        title: String,
        url: String,
        username: String,
        password: Zeroizing<String>,
    },
    LockVault,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IpcCredential {
    #[zeroize(skip)]
    pub id: Uuid,
    pub title: String,
    pub username: String,
    pub password: Zeroizing<String>,
    pub totp_secret: Option<Zeroizing<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IpcResponse {
    pub version: u32,
    pub id: Option<String>,
    pub ok: bool,
    pub data: Option<IpcResponseData>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcResponseData {
    Pong,
    Status {
        locked: bool,
        entry_count: Option<usize>,
    },
    Credentials {
        domain: String,
        entries: Vec<IpcCredential>,
    },
    Saved {
        #[zeroize(skip)]
        id: Uuid,
    },
    Locked,
}

impl IpcResponse {
    pub fn success(id: Option<String>, data: IpcResponseData) -> Self {
        Self {
            version: IPC_PROTOCOL_VERSION,
            id,
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(id: Option<String>, message: impl Into<String>) -> Self {
        Self {
            version: IPC_PROTOCOL_VERSION,
            id,
            ok: false,
            data: None,
            error: Some(message.into()),
        }
    }
}
