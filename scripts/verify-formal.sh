#!/usr/bin/env bash
# Formal verification runner for perlrs TCB:
# - Miri on perlrs-core (value + gc) and host WASM C-ABI tests
# - Kani bounded model checking harnesses (value_nanbox, gc_hash_bounds, ipc_bounds)
# - Z3 SMT translation validation for ARM64 JIT (proofs/z3/jit_arm64_tv.py)
# - Verus GC slot liveness & non-aliasing spec (proofs/verus/gc_slot_invariants.rs)
#
# Pass --strict (CI mode) to fail when optional provers (kani, z3, verus) are missing.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

STRICT=0
for arg in "$@"; do
  case "$arg" in
    --strict)
      STRICT=1
      ;;
    -h|--help)
      echo "Usage: $0 [--strict]"
      echo "  --strict   Fail if optional formal tools (kani, z3, verus) are not installed."
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

FAILS=0

run_step() {
  local label="$1"
  shift
  echo "==> [$label] $*"
  if "$@"; then
    echo "[PASS] $label"
  else
    echo "[FAIL] $label" >&2
    FAILS=$((FAILS + 1))
  fi
}

handle_missing_tool() {
  local label="$1"
  local hint="$2"
  if [[ "$STRICT" -eq 1 ]]; then
    echo "[FAIL] $label: required under --strict ($hint)" >&2
    FAILS=$((FAILS + 1))
  else
    echo "[SKIP] $label: not installed ($hint)"
  fi
}

# 1. Miri on core TCB (value + gc) and host WASM C-ABI tests.
if cargo +nightly miri --version >/dev/null 2>&1; then
  # Disable Miri isolation so host RNG/hash-seed initialization works cleanly while
  # still checking all unsafe pointer, aliasing, and memory-layout UB.
  export MIRIFLAGS="${MIRIFLAGS:--Zmiri-disable-isolation}"
  run_step "miri-core-value-gc" \
    cargo +nightly miri test -p perlrs-core --lib -- value gc
  run_step "miri-wasm-abi" \
    cargo +nightly miri test --lib wasm
else
  handle_missing_tool "miri" "install via: rustup +nightly component add miri"
fi

# 2. Kani harnesses: always syntax/typecheck with rustc; execute with cargo-kani when present.
KANI_FILES=(
  "proofs/kani/value_nanbox.rs"
  "proofs/kani/gc_hash_bounds.rs"
  "proofs/kani/ipc_bounds.rs"
)
TMP_KANI_OUT="$(mktemp -d)"
trap 'rm -rf "$TMP_KANI_OUT"' EXIT

for f in "${KANI_FILES[@]}"; do
  if [[ ! -f "$f" ]]; then
    echo "[FAIL] kani-missing: $f" >&2
    FAILS=$((FAILS + 1))
    continue
  fi
  base="$(basename "$f" .rs)"
  run_step "rustc-check-$base" \
    rustc --crate-type lib --edition 2021 -D warnings "$f" -o "$TMP_KANI_OUT/lib${base}.rlib"
done

if command -v kani >/dev/null 2>&1; then
  for f in "${KANI_FILES[@]}"; do
    base="$(basename "$f" .rs)"
    run_step "kani-$base" kani "$f"
  done
elif cargo kani --version >/dev/null 2>&1; then
  run_step "cargo-kani" cargo kani --workspace
else
  handle_missing_tool "kani" "install via: cargo install --locked kani-verifier && cargo kani setup"
fi

# 3. Z3 ARM64 JIT translation validator: always syntax-check; execute when z3-solver is present.
Z3_SCRIPT="proofs/z3/jit_arm64_tv.py"
if [[ ! -f "$Z3_SCRIPT" ]]; then
  echo "[FAIL] z3-missing: $Z3_SCRIPT" >&2
  FAILS=$((FAILS + 1))
else
  run_step "py-compile-jit-arm64-tv" python3 -m py_compile "$Z3_SCRIPT"
  if python3 -c "import z3" >/dev/null 2>&1; then
    run_step "z3-jit-arm64-tv" python3 "$Z3_SCRIPT"
  else
    handle_missing_tool "z3-jit-arm64-tv" "install via: python3 -m pip install z3-solver"
  fi
fi

# 4. Verus GC slot invariants spec: verify file presence & verus! block; run verus if installed.
VERUS_FILE="proofs/verus/gc_slot_invariants.rs"
if [[ -f "$VERUS_FILE" ]] && grep -q "verus!" "$VERUS_FILE"; then
  echo "[PASS] verus-spec-present: $VERUS_FILE"
  if command -v verus >/dev/null 2>&1; then
    run_step "verus-gc-slot-invariants" verus "$VERUS_FILE"
  else
    handle_missing_tool "verus" "install Verus from https://github.com/verus-lang/verus"
  fi
else
  echo "[FAIL] verus-spec-missing: $VERUS_FILE missing or lacks verus! block" >&2
  FAILS=$((FAILS + 1))
fi

echo ""
if [[ "$FAILS" -gt 0 ]]; then
  echo "Formal verification FAILED ($FAILS failing step(s))." >&2
  exit 1
fi
echo "Formal verification PASSED."
