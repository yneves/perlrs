# Contributing to perlrs

Read [`docs/code/standards.md`](docs/code/standards.md), [`docs/code/form.md`](docs/code/form.md),
and [`docs/guides/contributing.md`](docs/guides/contributing.md) before editing code,
tests, or documentation.

## Prerequisites

- Stable Rust toolchain `>= 1.82` (`rustup`)
- System `perl` (for differential tests and benchmarks; tested against `v5.34.1`)
- Node.js 20+ (for `scripts/check-docs.mjs` and `scripts/verify-iso.sh`)
- `wasm32-unknown-unknown` target (for WebAssembly rebuilds):
  ```bash
  rustup target add wasm32-unknown-unknown
  ```

## Running Tests & Gates

```bash
# Documentation corpus form, links, clause register, and all 11 ISO baselines
node scripts/check-docs.mjs
bash scripts/verify-iso.sh

# Full workspace unit, leak, portability, security, security parity, and differential tests
RUSTFLAGS="-D warnings" cargo test --workspace -- --test-threads=4

# Opt-in ARM64 JIT tests, hardened profile build, and formal verification (Miri/Kani/Z3/Verus)
RUSTFLAGS="-D warnings" cargo test --features jit -p perlrs-core --lib -- jit
cargo build --profile hardened
bash scripts/verify-formal.sh

# Build and verify WebAssembly bundle + all 51 playground checks (pure-Rust wasmi)
RUSTFLAGS="-D warnings" ./scripts/build-wasm.sh
bash scripts/verify-wasm.sh

# Cross-target compilation check across all 23 targets under -D warnings
bash scripts/check-targets.sh

# Performance gate (50 benchmarks, >= 2x faster & strictly lighter RSS vs perl)
bash benchmarks/bench.sh --assert-2x
PERLRS_NO_JIT=1 bash benchmarks/bench.sh --assert-2x

# Optional: official Perl/perl5 v5.34.1 t/ parity gate
bash scripts/fetch-perl5-tests.sh
bash scripts/parity.sh --gate
```

## Guidelines

- Keep all 8 crates warning-free across native, legacy, and `wasm32-unknown-unknown`
  targets (`PT-01`), and preserve `#![forbid(unsafe_code)]` and `unsafe` budgets (`SE-01`).
- Add a differential test in `tests/differential.rs` for Perl semantic fixes, a leak test
  in `tests/memory_leaks.rs` for GC changes, or a negative policy test in
  `tests/security_parity.rs` for security hardening.
- Prefer general VM, compiler, GC, and regex optimizations over benchmark-specific pattern
  matching.
- Keep normative facts in their single owning document (`VM-05`) and keep `docs/iso/*.json`
  baselines monotonic (`PT-03`).
- Never commit `.perl5-tests/` or temporary scratch files.
