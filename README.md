# Airgap

**A zero-network, offline-first password manager built in Rust & Tauri.**  
Argon2id + XChaCha20-Poly1305. Zero cloud, zero telemetry, literally zero HTTP crates in the dependency tree.

![Rust](https://img.shields.io/badge/Rust-1.75%2B-000000?logo=rust)
![Tauri](https://img.shields.io/badge/Tauri-v2-24C8DB?logo=tauri&logoColor=white)
![Manifest V3](https://img.shields.io/badge/Extension-Manifest%20V3-4285F4)
![Network](https://img.shields.io/badge/Network%20Crates-0-success)
![License](https://img.shields.io/badge/License-MIT-blue)

---

## Why Airgap?

Most password managers ask you to trust a cloud vendor, an always-on backend, or a massive JavaScript runtime with network permissions. **Airgap** takes the opposite approach:

- **100% offline by architecture** — No `reqwest`, `hyper`, `ureq`, or WebSocket crates exist anywhere in the Cargo dependency graph. The browser extension enforces `connect-src 'none'`.
- **Single-file encrypted vault** — Everything lives in a local `.lvault` file protected with modern authenticated encryption and atomic, verified writes.
- **Minimal local IPC** — The browser extension talks only to a headless Native Messaging bridge (`com.localvault.host`) over same-user OS-private IPC (no localhost HTTP server, no open TCP ports).
- **Auditable & lightweight** — Pure Rust cryptography, zero external npm runtime dependencies in the browser extension, and clean, modular crates.

---

## Security & Cryptography

| Layer | Implementation |
| :--- | :--- |
| **Key Derivation (KDF)** | **Argon2id** (`v0x13`), 64 MiB memory, 3 iterations, 4 lanes, 32-byte random salt |
| **Authenticated Encryption** | **XChaCha20-Poly1305** AEAD, fresh 24-byte random nonce per save, header-bound AAD |
| **Memory Hygiene** | `Zeroize` / `ZeroizeOnDrop` on derived keys, plaintext payloads, IPC messages, and vault handles |
| **Untrusted Header Bounds** | Strict caps on KDF JSON length (`≤ 1024 B`), Argon2 memory (`1 MiB..=1 GiB`), iterations (`1..=100`), and parallelism (`1..=64`) before allocation |
| **Atomic Persistence** | `NamedTempFile` (`0600` on Unix) → `sync_all()` → read-back AEAD verification → streamed `.bak` backup → atomic `persist()` → parent dir `sync_all()` |
| **Domain Matching** | Strict **eTLD+1** normalization via the embedded Public Suffix List (`psl`) + exact `localhost` and IPv4/IPv6 matching |
| **Local IPC Security** | `0700` dir / `0600` Unix Domain Socket (with anti-symlink & stale-socket guards + 5s client timeouts) on macOS/Linux; current-user SID DACL + `PIPE_REJECT_REMOTE_CLIENTS` Named Pipe on Windows |
| **Extension Hardening** | Manifest V3, strict CSP (`connect-src 'none'`), no `<all_urls>` or `host_permissions`, closed Shadow DOM UI, cross-origin iframe rejection, visibility/editability guards |

---

## Features

- **Desktop Vault & System Tray Daemon (Tauri v2)**
  - Single-instance lock & close-to-tray background operation
  - Non-blocking async Argon2id unlock, creation, rotation, and backup import (`spawn_blocking` off the global mutex)
  - Batched `O(1)` atomic backup import & `0600` streamed backup export
  - Configurable auto-lock timeout persisted to `settings.json` (fails safe to 5 minutes on corrupt config)
  - Conditional 20-second clipboard wipe (only clears if clipboard still holds the copied password)
  - Preserves encrypted `notes` and `totp_secret` across edits
  - Bias-free CSPRNG password generator (rejection sampling)
- **Browser Extension (Chrome, Brave, Edge, Firefox)**
  - Zero runtime dependencies, strict Manifest V3 CSP
  - Click-to-fill or `Alt+Shift+L` with smart login field detection (ignores search bars & helper buttons)
  - Scroll/resize-aware closed Shadow DOM badge & dropdown (`Escape` / outside-click close)
  - Inline save-login banner with error reporting when the vault is locked
  - Built-in bias-free password generator with copy confirmation & restricted-tab error handling

---

## Project Architecture

```text
local-vault/
├── core-crypto/        # Pure Rust crypto, .lvault format, PSL domain matching, atomic storage
├── native-host/        # Headless Native Messaging bridge (stdin/stdout <-> Unix socket / Named Pipe)
├── desktop/            # Tauri v2 desktop app, system tray daemon, and vanilla HTML/CSS/JS UI
├── browser-extension/  # Zero-dependency MV3 extension (Chrome, Brave, Edge, Firefox)
├── scripts/            # Cross-platform release build scripts (build-release.sh / .ps1)
└── .github/workflows/  # CI matrix (Ubuntu, macOS, Windows) + zero-network dependency audit
```

---

## Build from Source

### Prerequisites
- Rust stable toolchain (`1.75+`)
- Node.js `18+` (for browser extension tests)

### Quick Build & Test

```bash
# macOS / Linux
./scripts/build-release.sh

# Windows (PowerShell)
.\scripts\build-release.ps1
```

Or run steps manually:

```bash
HOST_TUPLE="$(rustc --print host-tuple)"
mkdir -p desktop/src-tauri/binaries
cargo build --release -p native-host
cp target/release/native-host "desktop/src-tauri/binaries/native-host-$HOST_TUPLE"

cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
node --test browser-extension/tests/extension.test.mjs
```

### Build Outputs
- `target/release/local-vault-desktop` (or `.exe`) — Airgap desktop app
- `target/release/native-host` (or `.exe`) — Native Messaging bridge
- `dist/local-vault-extension.zip` — Packaged browser extension

---

## Browser Extension Setup

1. **Chrome / Brave / Edge**
   - Open `chrome://extensions` (or `brave://extensions` / `edge://extensions`), enable **Developer mode**, and click **Load unpacked** → select `browser-extension/` (or unzip `dist/local-vault-extension.zip`).
   - Copy the generated **32-character Extension ID**.
2. **Firefox**
   - Open `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** → select `browser-extension/manifest.json`.
   - The Gecko ID is `local-vault@localvault.internal`.
3. **Register the Native Messaging Host**
   - Open **Airgap** → **Settings** → **Browser Native Host**, paste your Chrome/Firefox extension ID, and click **Register Browser Native Hosts**.
   - Or via CLI:
     ```bash
     native-host --install --chrome-id <32-char-id> --firefox-id local-vault@localvault.internal
     ```

---

## Known Design Decisions

- **No cloud sync (by design):** Airgap never opens a network socket. Back up or move your encrypted `.lvault` file however you choose (USB drive, local NAS, encrypted archive).
- **Strict PSL domain matching:** Domains without a known public suffix (e.g., `.local`, `.internal`, `.lan`) are rejected rather than matched loosely, preventing suffix ambiguity. Bare `localhost`, IPv4, and IPv6 addresses are supported directly.
- **Stable internal identifiers:** The `.lvault` binary format (`LVLT` magic, version `1`), crate names (`core-crypto`, `native-host`, `local-vault-desktop`), and Native Messaging host ID (`com.localvault.host`) remain unchanged for backward compatibility with existing vaults and browser registrations.

---

## Documentation

- [Architecture & Technical Design](docs/ARCHITECTURE.md)
- [Security Policy & Threat Model](SECURITY.md)
- [Contributing Guidelines](CONTRIBUTING.md)

---

## Roadmap

- Biometric unlock (macOS Touch ID & Windows Hello)
- Encrypted import from CSV, Bitwarden, and Chrome exports
- Opt-in exact-host matching for intranet domains (`.local`, `.internal`, `.lan`)

---

## License

MIT License © 2026 [Pixi Artworks](LICENSE).
