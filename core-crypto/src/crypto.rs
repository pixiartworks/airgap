use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};
use crate::model::{KdfParams, KEY_LEN, NONCE_LEN, SALT_LEN};

/// Generates a cryptographically secure 32-byte random salt.
pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Generates a cryptographically secure 24-byte random nonce for XChaCha20-Poly1305.
pub fn generate_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

pub const MIN_KDF_MEMORY_KIB: u32 = 1024;
pub const MAX_KDF_MEMORY_KIB: u32 = 1_048_576; // 1 GiB upper bound to prevent untrusted-header OOM
pub const MAX_KDF_ITERATIONS: u32 = 100;
pub const MAX_KDF_PARALLELISM: u32 = 64;

/// Derives a 256-bit encryption key from `master_password` and `salt` using Argon2id v0x13.
pub fn derive_key(
    master_password: &[u8],
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if params.memory_kib < MIN_KDF_MEMORY_KIB || params.memory_kib > MAX_KDF_MEMORY_KIB {
        return Err(VaultError::KdfError(format!(
            "memory_kib {} out of allowed bounds ({MIN_KDF_MEMORY_KIB}..={MAX_KDF_MEMORY_KIB})",
            params.memory_kib
        )));
    }
    if params.iterations == 0 || params.iterations > MAX_KDF_ITERATIONS {
        return Err(VaultError::KdfError(format!(
            "iterations {} out of allowed bounds (1..={MAX_KDF_ITERATIONS})",
            params.iterations
        )));
    }
    if params.parallelism == 0 || params.parallelism > MAX_KDF_PARALLELISM {
        return Err(VaultError::KdfError(format!(
            "parallelism {} out of allowed bounds (1..={MAX_KDF_PARALLELISM})",
            params.parallelism
        )));
    }

    let argon2_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| VaultError::KdfError(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(master_password, salt, key.as_mut())
        .map_err(|e| VaultError::KdfError(e.to_string()))?;

    Ok(key)
}

/// Encrypts `plaintext` with XChaCha20-Poly1305, binding `aad` to the authentication tag.
pub fn encrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from_slice(nonce);
    cipher
        .encrypt(xnonce, Payload { msg: plaintext, aad })
        .map_err(|_| VaultError::EncryptionFailed)
}

/// Decrypts `ciphertext` with XChaCha20-Poly1305 and verifies `aad` + Poly1305 tag.
pub fn decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let xnonce = XNonce::from_slice(nonce);
    let plaintext = cipher
        .decrypt(xnonce, Payload { msg: ciphertext, aad })
        .map_err(|_| VaultError::AuthenticationFailed)?;
    Ok(Zeroizing::new(plaintext))
}
