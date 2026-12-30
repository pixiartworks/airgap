pub mod crypto;
pub mod domain;
pub mod error;
pub mod model;
pub mod storage;

use std::path::{Path, PathBuf};

use chrono::Utc;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use error::{Result, VaultError};
pub use model::{KdfParams, NewVaultEntry, VaultEntry, VaultHeader, VaultPayload};

/// In-memory unlocked vault handle.
///
/// Automatically wipes the derived encryption key and all decrypted credential
/// entries from RAM when dropped or explicitly locked.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UnlockedVault {
    #[zeroize(skip)]
    path: PathBuf,
    #[zeroize(skip)]
    header: VaultHeader,
    key: Zeroizing<[u8; model::KEY_LEN]>,
    payload: VaultPayload,
}

impl UnlockedVault {
    /// Creates a new encrypted vault at `path` and persists it atomically.
    pub fn create(
        path: impl AsRef<Path>,
        master_password: Zeroizing<String>,
        kdf_params: KdfParams,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(VaultError::AlreadyExists(path.display().to_string()));
        }

        let salt = crypto::generate_salt();
        let key = crypto::derive_key(master_password.as_bytes(), &salt, &kdf_params)?;
        let mut header = VaultHeader {
            magic: model::VAULT_MAGIC,
            version: model::VAULT_FORMAT_VERSION,
            kdf: kdf_params,
            salt,
            nonce: crypto::generate_nonce(),
        };
        let payload = VaultPayload::default();

        storage::save_atomic(&path, &mut header, &payload, &key)?;

        Ok(Self {
            path,
            header,
            key,
            payload,
        })
    }

    /// Unlocks an existing vault at `path` using `master_password`.
    pub fn unlock(path: impl AsRef<Path>, master_password: Zeroizing<String>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let (header, key, payload) = storage::read_and_decrypt(&path, master_password.as_bytes())?;
        Ok(Self {
            path,
            header,
            key,
            payload,
        })
    }

    /// Consumes the vault handle and zeroizes all sensitive material in RAM.
    pub fn lock(self) {
        drop(self);
    }

    /// Adds a new credential entry, normalizes its domain if a URL is provided, and saves atomically.
    pub fn add_entry(&mut self, entry: NewVaultEntry) -> Result<Uuid> {
        let normalized_domain = entry
            .url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .map(domain::normalize_domain)
            .transpose()?;

        let now = Utc::now();
        let id = Uuid::new_v4();
        let vault_entry = VaultEntry {
            id,
            title: entry.title.clone(),
            url: entry.url.clone(),
            domain: normalized_domain,
            username: entry.username.clone(),
            password: entry.password.clone(),
            notes: entry.notes.clone(),
            totp_secret: entry.totp_secret.clone(),
            created_at: now,
            updated_at: now,
        };

        self.payload.entries.push(vault_entry);
        if let Err(err) = storage::save_atomic(&self.path, &mut self.header, &self.payload, &self.key)
        {
            self.payload.entries.pop();
            return Err(err);
        }

        Ok(id)
    }

    /// Adds multiple credential entries atomically, validating all domains before mutating
    /// memory and persisting to disk exactly once.
    pub fn add_entries_batch(&mut self, entries: Vec<NewVaultEntry>) -> Result<Vec<Uuid>> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }

        // Validate and normalize every domain before modifying in-memory state.
        let normalized_domains: Vec<Option<String>> = entries
            .iter()
            .map(|entry| {
                entry
                    .url
                    .as_deref()
                    .filter(|u| !u.trim().is_empty())
                    .map(domain::normalize_domain)
                    .transpose()
            })
            .collect::<Result<Vec<_>>>()?;

        let now = Utc::now();
        let original_len = self.payload.entries.len();
        let mut ids = Vec::with_capacity(entries.len());

        for (entry, normalized_domain) in entries.into_iter().zip(normalized_domains) {
            let id = Uuid::new_v4();
            ids.push(id);
            self.payload.entries.push(VaultEntry {
                id,
                title: entry.title.clone(),
                url: entry.url.clone(),
                domain: normalized_domain,
                username: entry.username.clone(),
                password: entry.password.clone(),
                notes: entry.notes.clone(),
                totp_secret: entry.totp_secret.clone(),
                created_at: now,
                updated_at: now,
            });
        }

        if let Err(err) = storage::save_atomic(&self.path, &mut self.header, &self.payload, &self.key)
        {
            self.payload.entries.truncate(original_len);
            return Err(err);
        }

        Ok(ids)
    }

    /// Retrieves an entry by its UUID.
    pub fn get_entry(&self, id: Uuid) -> Result<&VaultEntry> {
        self.payload
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or(VaultError::EntryNotFound(id))
    }

    /// Returns all decrypted entries in the vault.
    pub fn list_entries(&self) -> &[VaultEntry] {
        &self.payload.entries
    }

    /// Returns all entries whose normalized domain strictly matches `url_or_host`.
    pub fn find_by_domain(&self, url_or_host: &str) -> Vec<&VaultEntry> {
        self.payload
            .entries
            .iter()
            .filter(|e| {
                e.domain
                    .as_deref()
                    .is_some_and(|d| domain::domains_match(d, url_or_host))
            })
            .collect()
    }

    /// Updates an existing entry by UUID and saves atomically.
    pub fn update_entry(&mut self, id: Uuid, updated: NewVaultEntry) -> Result<()> {
        let normalized_domain = updated
            .url
            .as_deref()
            .filter(|u| !u.trim().is_empty())
            .map(domain::normalize_domain)
            .transpose()?;

        let idx = self
            .payload
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or(VaultError::EntryNotFound(id))?;

        let previous = self.payload.entries[idx].clone();
        let entry = &mut self.payload.entries[idx];
        entry.title = updated.title.clone();
        entry.url = updated.url.clone();
        entry.domain = normalized_domain;
        entry.username = updated.username.clone();
        entry.password = updated.password.clone();
        entry.notes = updated.notes.clone();
        entry.totp_secret = updated.totp_secret.clone();
        entry.updated_at = Utc::now();

        if let Err(err) = storage::save_atomic(&self.path, &mut self.header, &self.payload, &self.key)
        {
            self.payload.entries[idx] = previous;
            return Err(err);
        }

        Ok(())
    }

    /// Deletes an entry by UUID and saves atomically.
    pub fn delete_entry(&mut self, id: Uuid) -> Result<()> {
        let idx = self
            .payload
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or(VaultError::EntryNotFound(id))?;

        let removed = self.payload.entries.remove(idx);
        if let Err(err) = storage::save_atomic(&self.path, &mut self.header, &self.payload, &self.key)
        {
            self.payload.entries.insert(idx, removed);
            return Err(err);
        }

        Ok(())
    }

    /// Re-keys the vault with a new master password (and optional KDF parameters) and saves atomically.
    pub fn change_master_password(
        &mut self,
        new_master_password: Zeroizing<String>,
        new_kdf_params: Option<KdfParams>,
    ) -> Result<()> {
        let new_salt = crypto::generate_salt();
        let new_kdf = new_kdf_params.unwrap_or(self.header.kdf);
        let new_key = crypto::derive_key(new_master_password.as_bytes(), &new_salt, &new_kdf)?;

        let mut new_header = self.header.clone();
        new_header.salt = new_salt;
        new_header.kdf = new_kdf;

        storage::save_atomic(&self.path, &mut new_header, &self.payload, &new_key)?;
        self.header = new_header;
        self.key = new_key;

        Ok(())
    }

    /// Re-keys the vault using a pre-derived key, salt, and KDF parameters and saves atomically.
    pub fn rekey_with_derived(
        &mut self,
        new_salt: [u8; model::SALT_LEN],
        new_kdf: KdfParams,
        new_key: Zeroizing<[u8; model::KEY_LEN]>,
    ) -> Result<()> {
        let mut new_header = self.header.clone();
        new_header.salt = new_salt;
        new_header.kdf = new_kdf;

        storage::save_atomic(&self.path, &mut new_header, &self.payload, &new_key)?;
        self.header = new_header;
        self.key = new_key;

        Ok(())
    }

    /// Returns the vault's current Argon2id KDF parameters.
    pub fn kdf_params(&self) -> KdfParams {
        self.header.kdf
    }

    /// Returns the filesystem path of the vault file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn fast_kdf() -> KdfParams {
        KdfParams {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        }
    }

    fn sample_entry(title: &str, url: Option<&str>, password: &str) -> NewVaultEntry {
        NewVaultEntry {
            title: title.to_string(),
            url: url.map(str::to_string),
            username: "alice@example.com".to_string(),
            password: Zeroizing::new(password.to_string()),
            notes: Some(Zeroizing::new("secret note".to_string())),
            totp_secret: Some(Zeroizing::new("JBSWY3DPEHPK3PXP".to_string())),
        }
    }

    #[test]
    fn vault_create_add_unlock_crud_and_rotate_password() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("vault.db");

        let mut vault = UnlockedVault::create(
            &vault_path,
            Zeroizing::new("correct-horse-battery-staple".to_string()),
            fast_kdf(),
        )
        .unwrap();

        let id = vault
            .add_entry(sample_entry(
                "GitHub",
                Some("https://login.github.com/session"),
                "s3cr3t-pass",
            ))
            .unwrap();
        vault
            .add_entry(sample_entry(
                "Local Dev",
                Some("http://localhost:3000/login"),
                "local-pass",
            ))
            .unwrap();
        vault
            .add_entry(sample_entry(
                "Router",
                Some("http://192.168.1.1:8080/admin"),
                "router-pass",
            ))
            .unwrap();

        assert_eq!(vault.find_by_domain("https://github.com/settings").len(), 1);
        assert_eq!(vault.find_by_domain("https://github.com.evil.com").len(), 0);
        assert_eq!(vault.find_by_domain("localhost:5173").len(), 1);
        assert_eq!(vault.find_by_domain("192.168.1.1").len(), 1);

        vault.lock();

        // Re-unlock and verify persistence
        let mut reopened = UnlockedVault::unlock(
            &vault_path,
            Zeroizing::new("correct-horse-battery-staple".to_string()),
        )
        .unwrap();
        assert_eq!(reopened.list_entries().len(), 3);
        assert_eq!(reopened.get_entry(id).unwrap().password.as_str(), "s3cr3t-pass");

        // Update entry
        reopened
            .update_entry(
                id,
                sample_entry("GitHub Updated", Some("https://github.com"), "new-s3cr3t"),
            )
            .unwrap();
        assert_eq!(
            reopened.get_entry(id).unwrap().password.as_str(),
            "new-s3cr3t"
        );

        // Rotate master password
        reopened
            .change_master_password(Zeroizing::new("new-master-password".to_string()), None)
            .unwrap();
        reopened.lock();

        // Old password must fail
        assert!(matches!(
            UnlockedVault::unlock(
                &vault_path,
                Zeroizing::new("correct-horse-battery-staple".to_string())
            ),
            Err(VaultError::AuthenticationFailed)
        ));

        // New password must succeed
        let mut rotated = UnlockedVault::unlock(
            &vault_path,
            Zeroizing::new("new-master-password".to_string()),
        )
        .unwrap();
        assert_eq!(rotated.list_entries().len(), 3);

        // Delete entry
        rotated.delete_entry(id).unwrap();
        assert_eq!(rotated.list_entries().len(), 2);
    }

    #[test]
    fn wrong_password_is_rejected() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("vault.db");

        let vault = UnlockedVault::create(
            &vault_path,
            Zeroizing::new("master-1".to_string()),
            fast_kdf(),
        )
        .unwrap();
        vault.lock();

        let err = UnlockedVault::unlock(&vault_path, Zeroizing::new("wrong-pass".to_string()))
            .err()
            .unwrap();
        assert!(matches!(err, VaultError::AuthenticationFailed));
    }

    #[test]
    fn detects_tampered_ciphertext_and_tampered_header() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("vault.db");

        let mut vault = UnlockedVault::create(
            &vault_path,
            Zeroizing::new("master-1".to_string()),
            fast_kdf(),
        )
        .unwrap();
        vault
            .add_entry(sample_entry("Test", Some("https://example.com"), "pw"))
            .unwrap();
        vault.lock();

        let original = fs::read(&vault_path).unwrap();
        let (_, header_len) = storage::decode_header(&original).unwrap();

        // Flip a bit in the ciphertext
        let mut tampered_ct = original.clone();
        let last = tampered_ct.len() - 1;
        tampered_ct[last] ^= 0x01;
        fs::write(&vault_path, &tampered_ct).unwrap();
        assert!(matches!(
            UnlockedVault::unlock(&vault_path, Zeroizing::new("master-1".to_string())),
            Err(VaultError::AuthenticationFailed)
        ));

        // Flip a bit in the salt (part of AAD)
        let mut tampered_aad = original;
        tampered_aad[header_len - 30] ^= 0x01;
        fs::write(&vault_path, &tampered_aad).unwrap();
        assert!(matches!(
            UnlockedVault::unlock(&vault_path, Zeroizing::new("master-1".to_string())),
            Err(VaultError::AuthenticationFailed)
        ));
    }

    #[test]
    fn atomic_save_maintains_backup_and_cleans_temp_files() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("vault.db");
        let bak_path = dir.path().join("vault.db.bak");

        let mut vault = UnlockedVault::create(
            &vault_path,
            Zeroizing::new("master-1".to_string()),
            fast_kdf(),
        )
        .unwrap();
        assert!(!bak_path.exists());

        // Second save creates .bak containing v1 (0 entries) while vault.db has v2 (1 entry)
        vault
            .add_entry(sample_entry("Entry 1", Some("https://example.com"), "pw1"))
            .unwrap();
        vault.lock();

        assert!(bak_path.exists());
        let bak_vault =
            UnlockedVault::unlock(&bak_path, Zeroizing::new("master-1".to_string())).unwrap();
        assert_eq!(bak_vault.list_entries().len(), 0);
        bak_vault.lock();

        let live_vault =
            UnlockedVault::unlock(&vault_path, Zeroizing::new("master-1".to_string())).unwrap();
        assert_eq!(live_vault.list_entries().len(), 1);
    }

    #[test]
    fn add_entries_batch_persists_once_and_rolls_back_on_error() {
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("vault.db");

        let mut vault = UnlockedVault::create(
            &vault_path,
            Zeroizing::new("batch-master".to_string()),
            fast_kdf(),
        )
        .unwrap();

        let batch: Vec<NewVaultEntry> = (0..50)
            .map(|i| {
                sample_entry(
                    &format!("Entry {i}"),
                    Some("https://example.com"),
                    &format!("pw-{i}"),
                )
            })
            .collect();
        let ids = vault.add_entries_batch(batch).unwrap();
        assert_eq!(ids.len(), 50);
        assert_eq!(vault.list_entries().len(), 50);

        // Second entry has an invalid domain; entire batch must fail with zero partial writes.
        let bad_batch = vec![
            sample_entry("Good One", Some("https://good.example.com"), "pw-ok"),
            sample_entry("Bad One", Some("not a valid ::: url"), "pw-bad"),
        ];
        assert!(matches!(
            vault.add_entries_batch(bad_batch),
            Err(VaultError::InvalidDomain(_))
        ));
        assert_eq!(vault.list_entries().len(), 50);

        vault.lock();

        let reopened =
            UnlockedVault::unlock(&vault_path, Zeroizing::new("batch-master".to_string())).unwrap();
        assert_eq!(reopened.list_entries().len(), 50);
    }

    #[test]
    fn rejects_oversized_kdf_header_length() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&model::VAULT_MAGIC);
        bytes.extend_from_slice(&model::VAULT_FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        let err = storage::decode_header(&bytes).unwrap_err();
        assert!(matches!(err, VaultError::InvalidFormat(_)));
    }

    #[test]
    fn rejects_excessive_argon2_memory_param() {
        let salt = [0u8; model::SALT_LEN];
        let params = KdfParams {
            memory_kib: u32::MAX,
            iterations: 3,
            parallelism: 4,
        };
        let err = crypto::derive_key(b"master", &salt, &params).unwrap_err();
        assert!(matches!(err, VaultError::KdfError(_)));
    }
}
