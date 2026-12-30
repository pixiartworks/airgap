# Security Policy

## Cryptographic Summary

- **Key Derivation:** Argon2id (`v0x13`), 64 MiB memory, 3 iterations, 4 lanes, 32-byte CSPRNG salt
- **Authenticated Encryption:** XChaCha20-Poly1305 with a fresh 24-byte random nonce per save and header-bound AAD
- **Memory Hygiene:** `Zeroize` / `ZeroizeOnDrop` on derived keys, plaintext payloads, IPC frames, and unlocked vault handles
- **Untrusted Input Bounds:** KDF JSON length (`≤ 1024 B`), memory (`1 MiB..=1 GiB`), iterations (`1..=100`), and parallelism (`1..=64`) are validated before Argon2 allocation
- **Offline Architecture:** Zero HTTP/network crates in any Rust crate; browser extension CSP enforces `connect-src 'none'`
- **Local IPC:** `0700` dir / `0600` Unix Domain Socket (anti-symlink checks, 5s client timeouts) on macOS/Linux; current-user SID DACL + `PIPE_REJECT_REMOTE_CLIENTS` Named Pipe on Windows

## Threat Model

### What Airgap Protects Against
- Offline brute-force or dictionary attacks against a stolen `.lvault` file (mitigated by Argon2id memory-hard KDF)
- Silent tampering or bit-flipping of vault headers or ciphertexts (detected by XChaCha20-Poly1305 AEAD tag)
- Network exfiltration, cloud breaches, or telemetry leaks (no network stack exists in the codebase)
- Phishing via subdomain lookalikes or cross-origin iframes (strict eTLD+1 PSL matching and same-origin top-frame guards)
- Other local OS users reading your vault, backups, or IPC socket (`0600` files, `0700` socket dir, SID-restricted Named Pipe)
- Power-loss or crash corruption during saves (atomic `NamedTempFile`, `sync_all()`, read-back AEAD verify, `.bak` backup)

### What Airgap Does Not Protect Against
- A compromised operating system, root/admin malware, keyloggers, or screen-capture software running as your user while the vault is unlocked
- Physical memory inspection of a running unlocked process by an attacker with same-user debugger privileges
- A weak or reused master password chosen by the user
- Browser extensions with broad permissions reading page inputs after autofill

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through **GitHub Security Advisories**:
1. Open the repository's **Security** tab at `https://github.com/pixiartworks/airgap/security/advisories/new`.
2. Include a clear description, reproduction steps, affected OS/version, and potential impact.

Alternatively, contact Pixi Artworks privately via the contact address listed on the [Pixi Artworks GitHub profile](https://github.com/pixiartworks). We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
