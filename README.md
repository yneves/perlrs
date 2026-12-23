# perlrs

`perlrs` is a pure-Rust, from-scratch classic Perl 5 runtime and CLI focused on high performance, low memory overhead, and deterministic leak-free reclamation of cyclic object graphs.

## Architecture
- Register-based bytecode VM (`src/bytecode.rs`, `src/compiler.rs`, `src/vm.rs`) with NaN-boxed 64-bit `Value`s (`src/value.rs`), inline small strings (`<= 6B`), inline 15-byte hash keys (`MedKeyMap`), and arena-backed open-addressed string hash maps (`ArenaStrMap`).
- Immediate reference counting with an uncapped `O(n)` pure-ring fast path and Bacon-Rajan cycle collection (`src/gc.rs`), deterministic `DESTROY` scheduling, and generational weak references.
- Two-tier regex engine (`src/regex_engine.rs`) using linear-time `regex` (plus literal `memchr::memmem` fast path) and `fancy-regex` fallback for backreferences/lookarounds.
- **WebAssembly playground (`src/wasm.rs`, `src/platform.rs`, `web/`):** Zero-dependency `wasm32-unknown-unknown` build powering the classic `perldoc`-style interactive playground and 25 verified Perl one-liners at [yneves.com/perlrs](https://yneves.com/perlrs).
- **Optional macOS arm64 JIT (`src/jit.rs`):** Compiled under `#[cfg(all(target_os = "macos", target_arch = "aarch64"))]`. On all other architectures/OSes (or when `PERLRS_NO_JIT=1` is set), `perlrs` runs on the portable pure-Rust bytecode VM, which independently achieves `>= 2.0x` speedup and strictly lower RSS than classic C Perl v5.34.1 across the benchmark suite on macOS arm64 (non-arm64 Linux x86_64 benchmarks remain unmeasured).

## Commands
```bash
cargo test -- --test-threads=4
cargo build --release
bash benchmarks/bench.sh --assert-2x
PERLRS_NO_JIT=1 bash benchmarks/bench.sh --assert-2x
bash scripts/parity.sh --gate
./scripts/build-wasm.sh
python3 -m http.server 8765 --directory web
```
