#!/usr/bin/env bash
set -euo pipefail

# Cross-target compile verification for perlrs under RUSTFLAGS="-D warnings".
# Usage:
#   bash scripts/check-targets.sh              # check all 23 targets
#   bash scripts/check-targets.sh --install    # install any missing rustup std targets first

INSTALL_MISSING=0
if [ "${1:-}" = "--install" ]; then
  INSTALL_MISSING=1
fi

BIN_TARGETS=(
  aarch64-apple-darwin
  x86_64-apple-darwin
  x86_64-unknown-linux-gnu
  x86_64-unknown-linux-musl
  aarch64-unknown-linux-musl
  i686-unknown-linux-musl
  i586-unknown-linux-musl
  armv7-unknown-linux-musleabihf
  arm-unknown-linux-musleabi
  riscv64gc-unknown-linux-musl
  powerpc64-unknown-linux-gnu
  powerpc-unknown-linux-gnu
  s390x-unknown-linux-gnu
  x86_64-unknown-freebsd
  x86_64-unknown-netbsd
  x86_64-unknown-illumos
  x86_64-pc-solaris
  aarch64-linux-android
  x86_64-pc-windows-gnu
  i686-pc-windows-msvc
  aarch64-pc-windows-msvc
  wasm32-wasip1
)

WASM_LIB_TARGETS=(
  wasm32-unknown-unknown
)

ALL_TARGETS=("${BIN_TARGETS[@]}" "${WASM_LIB_TARGETS[@]}")

if command -v rustup >/dev/null 2>&1; then
  INSTALLED="$(rustup target list --installed)"
  MISSING=()
  for t in "${ALL_TARGETS[@]}"; do
    if ! printf '%s\n' "$INSTALLED" | grep -qx "$t"; then
      MISSING+=("$t")
    fi
  done
  if [ "${#MISSING[@]}" -gt 0 ]; then
    if [ "$INSTALL_MISSING" -eq 1 ]; then
      echo "Installing ${#MISSING[@]} missing rust-std targets..."
      rustup target add "${MISSING[@]}"
    else
      echo "Missing rust-std targets (${#MISSING[@]}): ${MISSING[*]}" >&2
      echo "Run: bash scripts/check-targets.sh --install" >&2
      exit 1
    fi
  fi
fi

PASS=0
FAIL=0
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

for t in "${BIN_TARGETS[@]}"; do
  if RUSTFLAGS="-D warnings" cargo check --bin perlrs --target "$t" >"$TMP_DIR/$t.log" 2>&1; then
    echo "PASS $t"
    PASS=$((PASS + 1))
  else
    echo "FAIL $t" >&2
    grep -E '^error(\[|:)' "$TMP_DIR/$t.log" | head -n 12 | sed 's/^/  /' >&2
    FAIL=$((FAIL + 1))
  fi
done

for t in "${WASM_LIB_TARGETS[@]}"; do
  if RUSTFLAGS="-D warnings" cargo check --lib --target "$t" >"$TMP_DIR/$t.log" 2>&1; then
    echo "PASS $t"
    PASS=$((PASS + 1))
  else
    echo "FAIL $t" >&2
    grep -E '^error(\[|:)' "$TMP_DIR/$t.log" | head -n 12 | sed 's/^/  /' >&2
    FAIL=$((FAIL + 1))
  fi
done

TOTAL=$((PASS + FAIL))
echo "Cross-target check summary: ${PASS}/${TOTAL} passed (${FAIL} failed)"
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi
