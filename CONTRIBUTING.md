# Contributing to Airgap

Thanks for your interest in contributing to **Airgap**. Please follow the guidelines below so reviews stay fast and focused.

## Prerequisites

- **Rust** stable toolchain (`1.75+`) with `clippy`
- **Node.js** `18+` (for browser extension unit tests)
- **Linux only (Tauri dependencies):** `libwebkit2gtk-4.1-dev`, `libappindicator3-dev`, `librsvg2-dev`, `patchelf`, `libssl-dev`

## Local Setup & Verification

Stage the `native-host` sidecar before building or testing the desktop crate:

```bash
# macOS / Linux
HOST_TUPLE="$(rustc --print host-tuple)"
mkdir -p desktop/src-tauri/binaries
cargo build --release -p native-host
cp target/release/native-host "desktop/src-tauri/binaries/native-host-$HOST_TUPLE"
```

Run the full check suite before opening a pull request:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
node --test browser-extension/tests/extension.test.mjs
```

## Non-Negotiable Rules

1. **Strict zero-network policy:** Do not add HTTP, WebSocket, telemetry, or networking crates (such as `reqwest`, `hyper`, `ureq`, or `tungstenite`) to any Cargo workspace member. CI enforces this automatically.
2. **Strict extension CSP:** Do not weaken `connect-src 'none'` or request `<all_urls>` / `host_permissions` in `browser-extension/manifest.json`.
3. **Backward-compatible `.lvault` format:** Do not alter the v1 binary header (`LVLT` magic, version `1`) without an explicit version bump and migration path.
4. **No secret leakage:** Never log plaintext passwords, keys, TOTP secrets, or notes to stdout/stderr or store them in browser storage.

## Coding Guidelines

- Keep changes minimal, focused, and well-tested.
- Every bug fix should include a targeted unit or integration test that fails before the fix and passes after.
- Pass `cargo clippy --workspace --all-targets -- -D warnings` with zero warnings.
- Run `cargo fmt` before submitting Rust changes.
