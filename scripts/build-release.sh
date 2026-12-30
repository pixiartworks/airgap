#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

HOST_TUPLE="$(rustc --print host-tuple 2>/dev/null || rustc -vV | awk '/^host:/ {print $2}')"
BIN_DIR="$ROOT_DIR/desktop/src-tauri/binaries"
mkdir -p "$BIN_DIR" "$ROOT_DIR/dist"

echo "==> [1/5] Building and staging native-host sidecar ($HOST_TUPLE)"
cargo build --release -p native-host
cp "$ROOT_DIR/target/release/native-host" "$BIN_DIR/native-host-$HOST_TUPLE"
chmod 0755 "$BIN_DIR/native-host-$HOST_TUPLE"

echo "==> [2/5] Running Rust workspace tests"
cargo test --workspace

echo "==> [3/5] Running browser extension tests"
node --test "$ROOT_DIR/browser-extension/tests/extension.test.mjs"

echo "==> [4/5] Building desktop release"
if cargo tauri --version >/dev/null 2>&1; then
  (cd "$ROOT_DIR/desktop/src-tauri" && cargo tauri build)
else
  cargo build --release -p local-vault-desktop
fi

echo "==> [5/5] Packaging browser extension zip"
rm -f "$ROOT_DIR/dist/local-vault-extension.zip"
(
  cd "$ROOT_DIR/browser-extension"
  if command -v zip >/dev/null 2>&1; then
    zip -r "$ROOT_DIR/dist/local-vault-extension.zip" . -x "tests/*" "tests/**" ".*"
  else
    python3 -c '
import os, zipfile
out = os.path.abspath("../dist/local-vault-extension.zip")
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
    for root, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if d != "tests" and not d.startswith(".")]
        for f in files:
            if f.startswith("."):
                continue
            p = os.path.join(root, f)
            zf.write(p, os.path.relpath(p, "."))
'
  fi
)

echo "Release build complete:"
echo "  Sidecar : $BIN_DIR/native-host-$HOST_TUPLE"
echo "  Desktop : $ROOT_DIR/target/release/local-vault-desktop"
echo "  Ext Zip : $ROOT_DIR/dist/local-vault-extension.zip"
