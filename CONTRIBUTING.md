# Contributing to perlrs

Thanks for helping improve `perlrs`!

## Prerequisites
- Stable Rust toolchain (`rustup`)
- System `perl` (for differential tests and benchmarks; tested against `v5.34.1`)
- Node.js 22+ and `wasm32-unknown-unknown` target (for WebAssembly verification):
  ```bash
  rustup target add wasm32-unknown-unknown
  ```

## Running Tests & Gates
```bash
# Core unit, memory leak, and differential tests against system perl (must pass with 0 warnings)
RUSTFLAGS="-D warnings" cargo test -- --test-threads=4

# Build and verify WebAssembly bundle + all 25 playground one-liners
RUSTFLAGS="-D warnings" ./scripts/build-wasm.sh
node scripts/verify-wasm.mjs

# Performance gate (50 benchmarks, >= 2x faster & strictly lighter RSS vs perl)
bash benchmarks/bench.sh --assert-2x
PERLRS_NO_JIT=1 bash benchmarks/bench.sh --assert-2x

# Optional: official Perl/perl5 v5.34.1 t/ parity gate
bash scripts/fetch-perl5-tests.sh
bash scripts/parity.sh --gate
```

## Guidelines
- Keep changes warning-free across native and `wasm32-unknown-unknown` targets.
- Add a differential test in `tests/differential.rs` for Perl semantic fixes or a leak test in `tests/memory_leaks.rs` for GC changes.
- Prefer general VM/compiler/GC optimizations over benchmark-specific pattern matching.
- Never commit `.perl5-tests/` or temporary scratch files.
