# perlrs

[![CI](https://github.com/yneves/perlrs/actions/workflows/ci.yml/badge.svg)](https://github.com/yneves/perlrs/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yneves/perlrs)](https://github.com/yneves/perlrs/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Live Playground](https://img.shields.io/badge/playground-yneves.com%2Fperlrs-2b4c7e)](https://yneves.com/perlrs)

**`perlrs`** is a fast, leak-free Classic Perl 5 runtime, bytecode VM, optional macOS ARM64 loop JIT, and WebAssembly engine written from scratch in pure Rust.

Try it directly in your browser (classic `perldoc` UI + 25 verified Perl one-liners): **[yneves.com/perlrs](https://yneves.com/perlrs)**

## Install

### Prebuilt Binaries (macOS, Linux, Windows, WASM)
Download archives and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/yneves/perlrs/releases/latest).

### From Source (Cargo)
```bash
cargo install --git https://github.com/yneves/perlrs
```

## Quickstart
```bash
perlrs -e 'print "Just another Perl hacker\n"'
perlrs -lane '$c{$F[2]}++; END { print "$_: $c{$_}" for sort keys %c }' access.log
perlrs -F, -lane '$sum{$F[0]} += $F[2]; END { printf "%s: %.2f\n", $_, $sum{$_} for sort keys %sum }' sales.csv
perlrs --gc-stats -e 'for (1..50000) { my $a={}; my $b={}; $a->{n}=$b; $b->{n}=$a }'
perlrs --disasm -e 'my $s=0; $s+=$_ for 1..10; print $s'
```

## Performance vs Classic C `perl v5.34.1`

Measured on macOS ARM64 (`benchmarks/bench.sh --assert-2x`, 1 warmup + 5 interleaved A/B median trials, separate peak RSS measurement, identical stdout asserted on all 42 benchmarks):

- **JIT enabled:** **`2.12x–33.31x` faster** and **`1.07x–27.37x` lighter RSS** (`42/42` passing)
- **No-JIT (`PERLRS_NO_JIT=1`, pure bytecode VM):** **`2.13x–5.02x` faster** and **`1.07x–27.32x` lighter RSS** (`42/42` passing)

| Workload | `perlrs` | `perl v5.34.1` | Speedup | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Numeric loop (`1..20M`, ARM64 JIT) | `0.0129s` | `0.4297s` | **33.31x** | `3.23 MB` vs `3.72 MB` (`1.15x`) |
| Hash word frequency (1M inserts, 5k keys) | `0.0262s` | `0.0732s` | **2.80x** | `3.84 MB` vs `4.48 MB` (`1.17x`) |
| Regex `s///g` on ~15 MB text | `0.0489s` | `0.2347s` | **4.80x** | `30.80 MB` vs `32.86 MB` (`1.07x`) |
| OO `bless` + 2M method calls | `0.0477s` | `0.1619s` | **3.39x** | `3.23 MB` vs `3.80 MB` (`1.17x`) |
| Log one-liner (`-n -a`, 200k lines) | `0.0212s` | `0.0518s` | **2.44x** | `3.34 MB` vs `3.91 MB` (`1.17x`) |
| Cyclic graph (400k cycles) | `0.0413s` | `0.1345s` | **3.26x** | `7.94 MB` vs `195.75 MB` (**24.66x**) |
| 3-key 3-node ring (250k cycles) | `0.0330s` | `0.1488s` | **4.50x** | `8.02 MB` vs `219.38 MB` (**27.37x**) |
| 400k parent/child tree (stress probe) | `0.0695s` | `0.1923s` | **2.77x** | `8.08 MB` vs `334.77 MB` (**41.44x**) |

*Non-ARM64 / Linux x86_64 benchmarks have not been measured yet.*

## Zero-Leak Cycle GC

Classic Perl 5 relies on pure reference counting, so cyclic references (`$a->{n} = $b; $b->{n} = $a`) and self-referencing closures leak unless manually broken with `Scalar::Util::weaken`.

`perlrs` pairs immediate reference counting (preserving deterministic `DESTROY` execution on scope exit) with a **Bacon-Rajan trial-deletion cycle collector**, an uncapped `O(n)` closed-component fast collector, and generational weak references. Inspect reclamation anytime with `--gc-stats`.

## Honest Parity Status (`Perl/perl5 v5.34.1`)

`perlrs` v0.1.0 is an active, fast Classic Perl 5 runtime—not yet a full drop-in replacement for every C Perl edge case or XS/CPAN module:

| Suite | Status | Notes |
| --- | --- | --- |
| Rust test suite (`unit`, `memory_leaks`, `differential`) | **60/60 PASS** | 44 differential vs `perl v5.34.1`, 7 leak tests, 9 core unit tests |
| WASM one-liner verification (`scripts/verify-wasm.mjs`) | **25/25 PASS** | Clock import, `--with-disasm`, prime regex, and cycle GC verified |
| Official `t/base` (`Perl/perl5 v5.34.1`) | 8/9 PASS | `base/rs.t` 41/41 ok (4 VMS skips); `base/lex.t` reaches line 504 (`...`) |
| Official `t/cmd` (`Perl/perl5 v5.34.1`) | 3/5 PASS | `cmd/for.t` 12/16, `cmd/subval.t` 35/36 |
| Official `t/` full pure-Perl sweep | 52/517 PASS | 457 fail, 8 timeout; `t/re/re_tests` 973/1440 (67.6%) |

## Architecture
- **64-bit NaN-boxed `Value` (`src/value.rs`):** Unboxed signed 48-bit integers, IEEE-754 floats, `undef`, inline small strings (`<= 6B`), and heap handles.
- **Register bytecode VM (`src/bytecode.rs`, `src/compiler.rs`, `src/vm.rs`):** Fused `ForIntStep` loops, 4-slot inline `PerlHash::Small`, 15-byte inline hash keys (`MedKeyMap`), and arena-backed string hash maps (`ArenaStrMap`).
- **Cycle-collecting heap (`src/gc.rs`):** Immediate reference counting + Bacon-Rajan cycle collection + deterministic `DESTROY` + generational weak references.
- **Three-tier regex engine (`src/regex_engine.rs`):** SIMD literal `memchr::memmem` finder, anchored-class capture fast path + linear-time `regex`, and `fancy-regex` fallback for backreferences/lookarounds.
- **Optional macOS ARM64 loop JIT (`src/jit.rs`):** Enabled under `#[cfg(all(target_os = "macos", target_arch = "aarch64"))]`; all other targets (and `PERLRS_NO_JIT=1`) run the portable bytecode VM.
- **WebAssembly runtime (`src/platform.rs`, `src/wasm.rs`, `web/`):** Zero-JS-dependency `wasm32-unknown-unknown` binary (~849 KB gzipped) running inside a Web Worker with an in-memory `STDIN`/`STDOUT`/`STDERR` sandbox and classic `perldoc` UI.

## Development & Verification
```bash
cargo test -- --test-threads=4
cargo build --release
bash benchmarks/bench.sh --assert-2x
PERLRS_NO_JIT=1 bash benchmarks/bench.sh --assert-2x
bash scripts/parity.sh --gate

# WebAssembly build, verification, and local preview
./scripts/build-wasm.sh
node scripts/verify-wasm.mjs
python3 -m http.server 8765 --directory web
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md) for more details.

## License
[MIT](LICENSE) © 2026 Yuri Neves Silveira
