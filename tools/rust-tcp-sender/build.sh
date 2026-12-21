#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd -P)
out="${1:?usage: bash build.sh /absolute/path/to/smoltcp-cost}"
[[ "$out" == /* ]]
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export RUSTC
RUSTC=$(rustup which rustc)
cargo=$(rustup which cargo)
host=$("$RUSTC" -vV | sed -n 's/^host: //p')
sysroot=$("$RUSTC" --print sysroot)
lld="$sysroot/lib/rustlib/$host/bin/rust-lld"
test -x "$lld"
export SMOL_LLD="$lld"
cat > "$tmp/linker" <<'LINKER'
#!/bin/sh
exec "$SMOL_LLD" -flavor gnu "$@"
LINKER
chmod 755 "$tmp/linker"
cd "$here"
CARGO_TARGET_DIR="$tmp/target" RUSTFLAGS="-C linker=$tmp/linker -C linker-flavor=ld -C target-cpu=x86-64-v3" \
  "$cargo" build --locked --release --target x86_64-unknown-linux-musl
cp "$tmp/target/x86_64-unknown-linux-musl/release/smoltcp-cost" "$out"
