# Airgap Architecture

Airgap is structured as four focused components with strict separation of privileges and zero network dependencies.

```text
Browser Extension (MV3, connect-src 'none')
        │  chrome.runtime.sendNativeMessage (stdio, 32-bit length-prefixed JSON)
        ▼
native-host (com.localvault.host)
        │  Unix Domain Socket (0700/0600) or Windows Named Pipe (SID DACL)
        ▼
desktop (Tauri v2 daemon & system tray)
        │  In-memory UnlockedVault (ZeroizeOnDrop)
        ▼
core-crypto (.lvault file, Argon2id + XChaCha20-Poly1305)
```

---

## 1. `core-crypto/`

Pure Rust crate responsible for vault cryptography, domain normalization, and crash-safe persistence.

### `.lvault` Binary Envelope (Version 1)
```text
[4B magic: "LVLT"][2B version: 1 LE][4B kdf_json_len LE][kdf_json][32B salt][24B nonce][ciphertext + 16B Poly1305 tag]
```
- **AAD:** The entire header prefix (magic, version, KDF length + JSON, salt, nonce) is passed as Associated Authenticated Data to XChaCha20-Poly1305, so any header modification fails authentication.
- **Untrusted Header Validation:** Before slicing or invoking Argon2id, `decode_header` caps `kdf_json_len` to `1..=1024` bytes, and `derive_key` bounds `memory_kib` (`1024..=1_048_576`), `iterations` (`1..=100`), and `parallelism` (`1..=64`).
- **KDF Defaults:** Argon2id `v0x13`, 64 MiB memory, 3 iterations, 4 lanes, 32-byte salt, 32-byte derived key.
- **AEAD:** XChaCha20-Poly1305 with a fresh 24-byte random nonce on every save.
- **Memory Hygiene:** `UnlockedVault`, `VaultEntry`, `NewVaultEntry`, and `VaultPayload` derive `Zeroize` / `ZeroizeOnDrop`, and keys/plaintexts are wrapped in `Zeroizing<_>`.

### Atomic Persistence
Every write in `storage::save_atomic`:
1. Generates a fresh 24-byte nonce and encrypts the payload with header-bound AAD.
2. Writes to a `NamedTempFile` in the target directory (`0600` on Unix), flushes, and calls `sync_all()`.
3. Re-reads the temp file from disk and verifies AEAD decryption and JSON deserialization.
4. If the target file exists, streams it via `std::io::copy` into a `0600` `.bak` temp file, syncs, and atomically persists it.
5. Atomically persists the new vault temp file over the target and calls `sync_all()` on the parent directory (Unix).

`UnlockedVault::add_entries_batch` validates all domains first and persists once (`O(1)` atomic writes for bulk imports).

### Domain Matching
`domain::normalize_domain` parses URLs/hosts, supports bare `localhost` and IPv4/IPv6 addresses, and reduces standard domains to their registrable eTLD+1 via the embedded Public Suffix List (`psl`). Domains without a known public suffix are rejected to avoid ambiguous matching.

---

## 2. `native-host/`

Headless Native Messaging bridge spawned on demand by the browser.

- **Framing (`framing.rs`):** Strict 32-bit native-endian length prefix followed by UTF-8 JSON. Zero-length frames and payloads over `1,048,576` bytes (1 MB) are rejected before allocation. Diagnostics are never written to `stdout`.
- **CLI Arguments (`main.rs`):** Supports `--install`, `--uninstall`, `--dry-run`, `--chrome-id`, `--firefox-id`. Ignores browser-injected positional origins, manifest paths, and Windows `--parent-window=` flags.
- **Unix IPC (`ipc.rs`):** Stores `daemon.sock` inside a `0700` directory with `0600` socket permissions. Refuses to unlink symlinks or non-socket files. Accepted connections have 5-second read/write timeouts; transient client errors do not stop the listener loop.
- **Windows IPC (`ipc.rs`):** Single persistent Named Pipe handle (`PIPE_REJECT_REMOTE_CLIENTS` + `FILE_FLAG_FIRST_PIPE_INSTANCE`) restricted via SDDL DACL to the current user's SID. Reuses the handle across requests (`FlushFileBuffers` + `DisconnectNamedPipe`). Clients retry on `ERROR_PIPE_BUSY` up to 2 seconds.
- **Manifest Installer (`manifest.rs`):** Validates Chromium extension IDs (32 lowercase `[a-p]` characters) and reports only actually-existing files removed during uninstall.

---

## 3. `desktop/`

Tauri v2 desktop vault application and background tray daemon.

- **Concurrency:** Heavy Argon2id operations (`create_vault`, `unlock_vault`, `rotate_master_password`, `import_encrypted_backup`) run asynchronously inside `tauri::async_runtime::spawn_blocking` without holding `SharedVaultState`. The mutex is acquired briefly only to inspect preconditions and commit state.
- **IPC Lifecycle:** Spawns the `IpcListener` on a background thread. The tray **Quit** action locks the vault, sets the shutdown flag, and sends a `Ping` to unblock `accept()` so `UnixIpcListener::drop` unlinks `daemon.sock`.
- **Auto-Lock & Settings:** A 5-second watchdog checks inactivity against `auto_lock_minutes`, persisted atomically to `settings.json` (`0600` on Unix). Corrupt or unreadable JSON fails safe to `Some(5)` minutes; explicit `{"auto_lock_minutes": null}` disables auto-lock.
- **Clipboard Hygiene:** `copy_password` spawns a conditional 20-second wipe on `tauri::async_runtime::spawn` (with blocking `arboard` calls inside `spawn_blocking`). Clears the clipboard only if no newer copy occurred and the clipboard still holds the original secret.
- **Backup Export:** Streams encrypted bytes via `NamedTempFile` (`0600` on Unix) with `sync_all()` and atomic `persist()`.
- **UI Security:** Strict CSP, `get_entry_details` preserves `notes` and `totp_secret` during edits without exposing them in `list_entries`, `[hidden] { display: none !important; }` enforces hidden locked views, and the password generator uses rejection sampling.

---

## 4. `browser-extension/`

Zero-dependency Manifest V3 extension supporting Chrome, Brave, Edge, and Firefox.

- **Permissions & CSP:** `nativeMessaging`, `activeTab`, `scripting`, `storage` only — no `<all_urls>` and no `host_permissions`. CSP sets `connect-src 'none'`.
- **Runtime Guards (`content.js`):** Single source of truth (tested directly via `node:vm`). Enforces same-origin top-frame checks and strict visibility/editability guards (`display`, `visibility`, `opacity`, `offsetParent`, `getBoundingClientRect`).
- **Autofill & Auto-Save UX:** Excludes search bars from username detection and ignores non-submit helper buttons (`Show password`, `Cancel`, `Forgot`, etc.) for auto-save prompts. The capture-phase click listener short-circuits before scanning inputs. Failed saves keep the banner visible with inline error messages.
- **Overlay Isolation:** Badge, dropdown, and save banner render inside closed Shadow DOM hosts, reposition on rAF-throttled scroll/resize events, and close on `Escape` or outside pointer clicks.
- **Popup (`popup.js`):** Never caches credentials in extension storage (only generator preferences). Handles restricted tabs (`chrome://`) gracefully and confirms password copy.
