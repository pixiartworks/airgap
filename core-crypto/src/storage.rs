use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::crypto::{decrypt, derive_key, encrypt, generate_nonce};
use crate::error::{Result, VaultError};
use crate::model::{
    KdfParams, VaultHeader, VaultPayload, KEY_LEN, NONCE_LEN, SALT_LEN, VAULT_FORMAT_VERSION,
    VAULT_MAGIC,
};

#[cfg(unix)]
fn set_private_permissions(file: &File) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_private_permissions(_file: &File) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> Result<()> {
    let dir = File::open(parent)?;
    dir.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) -> Result<()> {
    Ok(())
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

/// Serializes the [`VaultHeader`] into its canonical binary envelope prefix.
///
/// Layout: `[4B magic][2B version LE][4B kdf_json_len LE][kdf_json][32B salt][24B nonce]`
pub fn encode_header(header: &VaultHeader) -> Result<Vec<u8>> {
    let kdf_bytes = serde_json::to_vec(&header.kdf)?;
    let kdf_len = u32::try_from(kdf_bytes.len())
        .map_err(|_| VaultError::InvalidFormat("KDF params too large".to_string()))?;

    let mut out = Vec::with_capacity(4 + 2 + 4 + kdf_bytes.len() + SALT_LEN + NONCE_LEN);
    out.extend_from_slice(&header.magic);
    out.extend_from_slice(&header.version.to_le_bytes());
    out.extend_from_slice(&kdf_len.to_le_bytes());
    out.extend_from_slice(&kdf_bytes);
    out.extend_from_slice(&header.salt);
    out.extend_from_slice(&header.nonce);
    Ok(out)
}

pub const MAX_KDF_JSON_BYTES: usize = 1024;

/// Parses a [`VaultHeader`] from `bytes` and returns `(header, header_byte_len)`.
pub fn decode_header(bytes: &[u8]) -> Result<(VaultHeader, usize)> {
    const MIN_PREFIX: usize = 4 + 2 + 4;
    if bytes.len() < MIN_PREFIX {
        return Err(VaultError::InvalidFormat("file too short for header".to_string()));
    }

    let mut magic = [0u8; 4];
    magic.copy_from_slice(&bytes[0..4]);
    if magic != VAULT_MAGIC {
        return Err(VaultError::InvalidFormat("invalid magic bytes".to_string()));
    }

    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != VAULT_FORMAT_VERSION {
        return Err(VaultError::UnsupportedVersion(version));
    }

    let kdf_len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    if kdf_len == 0 || kdf_len > MAX_KDF_JSON_BYTES {
        return Err(VaultError::InvalidFormat(format!(
            "KDF header length {kdf_len} is out of allowed bounds (1..={MAX_KDF_JSON_BYTES})"
        )));
    }
    let total_header_len = MIN_PREFIX
        .checked_add(kdf_len)
        .and_then(|n| n.checked_add(SALT_LEN))
        .and_then(|n| n.checked_add(NONCE_LEN))
        .ok_or_else(|| VaultError::InvalidFormat("header length overflow".to_string()))?;

    if bytes.len() < total_header_len {
        return Err(VaultError::InvalidFormat("truncated vault header".to_string()));
    }

    let kdf_slice = &bytes[MIN_PREFIX..MIN_PREFIX + kdf_len];
    let kdf: KdfParams = serde_json::from_slice(kdf_slice)
        .map_err(|e| VaultError::InvalidFormat(format!("invalid KDF params: {e}")))?;

    let salt_start = MIN_PREFIX + kdf_len;
    let nonce_start = salt_start + SALT_LEN;

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes[salt_start..nonce_start]);

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&bytes[nonce_start..total_header_len]);

    let header = VaultHeader {
        magic,
        version,
        kdf,
        salt,
        nonce,
    };

    Ok((header, total_header_len))
}

/// Reads a vault file from disk, derives the key using `master_password`, and decrypts the payload.
pub fn read_and_decrypt(
    path: &Path,
    master_password: &[u8],
) -> Result<(VaultHeader, Zeroizing<[u8; KEY_LEN]>, VaultPayload)> {
    if !path.exists() {
        return Err(VaultError::NotFound(path.display().to_string()));
    }

    let bytes = fs::read(path)?;
    let (header, header_len) = decode_header(&bytes)?;
    let aad = &bytes[..header_len];
    let ciphertext = &bytes[header_len..];

    let key = derive_key(master_password, &header.salt, &header.kdf)?;
    let plaintext = decrypt(&key, &header.nonce, ciphertext, aad)?;
    let payload: VaultPayload = serde_json::from_slice(&plaintext)?;

    Ok((header, key, payload))
}

/// Reads `path` back from disk and verifies AEAD decryption integrity using `key`.
pub fn verify_file_with_key(path: &Path, key: &[u8; KEY_LEN]) -> Result<()> {
    let bytes = fs::read(path)?;
    let (header, header_len) = decode_header(&bytes)?;
    let aad = &bytes[..header_len];
    let ciphertext = &bytes[header_len..];

    let plaintext = decrypt(key, &header.nonce, ciphertext, aad)
        .map_err(|e| VaultError::IntegrityCheckFailed(e.to_string()))?;
    let _: VaultPayload = serde_json::from_slice(&plaintext)
        .map_err(|e| VaultError::IntegrityCheckFailed(e.to_string()))?;
    Ok(())
}

/// Atomically saves the encrypted vault across Windows, macOS, and Linux:
/// 1. Generates a fresh 24-byte nonce and encrypts `payload` with the header as AAD.
/// 2. Writes to a [`NamedTempFile`] in the target directory (`0600` on Unix), flushes, and calls `sync_all()`.
/// 3. Re-reads the temp file and verifies AEAD decryption integrity with `key`.
/// 4. If `path` exists, atomically writes and syncs a `.bak` backup of the previous valid state.
/// 5. Atomically replaces `path` via `NamedTempFile::persist` and syncs the parent directory on Unix.
pub fn save_atomic(
    path: &Path,
    header: &mut VaultHeader,
    payload: &VaultPayload,
    key: &[u8; KEY_LEN],
) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    header.nonce = generate_nonce();
    let header_bytes = encode_header(header)?;
    let plaintext = Zeroizing::new(serde_json::to_vec(payload)?);
    let ciphertext = encrypt(key, &header.nonce, &plaintext, &header_bytes)?;

    let mut tmp = NamedTempFile::new_in(parent)?;
    set_private_permissions(tmp.as_file())?;
    tmp.as_file_mut().write_all(&header_bytes)?;
    tmp.as_file_mut().write_all(&ciphertext)?;
    tmp.as_file_mut().flush()?;
    tmp.as_file().sync_all()?;

    verify_file_with_key(tmp.path(), key)?;

    if path.exists() {
        let mut existing_file = File::open(path)?;
        let bak_path = backup_path_for(path);
        let mut bak_tmp = NamedTempFile::new_in(parent)?;
        set_private_permissions(bak_tmp.as_file())?;
        std::io::copy(&mut existing_file, bak_tmp.as_file_mut())?;
        bak_tmp.as_file_mut().flush()?;
        bak_tmp.as_file().sync_all()?;
        bak_tmp
            .persist(&bak_path)
            .map_err(|e| VaultError::Io(e.error))?;
    }

    tmp.persist(path).map_err(|e| VaultError::Io(e.error))?;
    sync_parent_dir(parent)?;

    Ok(())
}
