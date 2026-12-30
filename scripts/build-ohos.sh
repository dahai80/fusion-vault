#!/usr/bin/env bash
# Stage the OHOS build artifacts into the HAP shell project.
#
# 1. Cross-compiles the Rust crates for aarch64-unknown-linux-ohos:
#    - vault-cli   (static binary, host-side/dev flows)
#    - vault-daemon cdylib (libvault_daemon.so, dlopen'd in-process by the app)
# 2. Copies libvault_daemon.so into entry/libs/arm64-v8a/ so hvigor packages
#    it inside the HAP.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET=aarch64-unknown-linux-ohos
LIBS_DIR="$ROOT/platform/ohos/hap/fusion-vault-shell/entry/libs/arm64-v8a"

cd "$ROOT"
# Homebrew cargo has no rustup toolchains/ohos target; force rustup's cargo.
export PATH="$HOME/.cargo/bin:$PATH"

echo "[build-ohos] building release for $TARGET" >&2
cargo build --release --target "$TARGET" -p vault-cli -p vault-daemon

mkdir -p "$LIBS_DIR"
cp "target/$TARGET/release/libvault_daemon.so" "$LIBS_DIR/libvault_daemon.so"
echo "[build-ohos] staged $LIBS_DIR/libvault_daemon.so" >&2
