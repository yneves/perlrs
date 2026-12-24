#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if ! rustup target list --installed | grep -q '^wasm32-unknown-unknown$'; then
  echo "Installing Rust target wasm32-unknown-unknown..."
  rustup target add wasm32-unknown-unknown
fi

echo "Building perlrs.wasm (wasm32-unknown-unknown, --release)..."
cargo build --target wasm32-unknown-unknown --release --lib

mkdir -p web/pkg
cp target/wasm32-unknown-unknown/release/perlrs.wasm web/pkg/perlrs.wasm
chmod 644 web/pkg/perlrs.wasm

if command -v wasm-opt >/dev/null 2>&1; then
  echo "Optimizing with wasm-opt -Oz..."
  wasm-opt -Oz --strip-debug --strip-producers web/pkg/perlrs.wasm -o web/pkg/perlrs.wasm
fi

RAW_BYTES=$(wc -c < web/pkg/perlrs.wasm | tr -d ' ')
GZIP_BYTES=$(gzip -nc web/pkg/perlrs.wasm | wc -c | tr -d ' ')
RAW_KB=$(awk -v b="$RAW_BYTES" 'BEGIN { printf "%.1f KB", b / 1024 }')
GZIP_KB=$(awk -v b="$GZIP_BYTES" 'BEGIN { printf "%.1f KB", b / 1024 }')
echo "Built web/pkg/perlrs.wasm: raw=${RAW_BYTES} bytes (${RAW_KB}), gzip=${GZIP_BYTES} bytes (${GZIP_KB})"
