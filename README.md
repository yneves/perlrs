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

Measured on macOS ARM64 (`benchmarks/bench.sh --assert-2x`, 1 warmup + 5 interleaved A/B median trials, separate peak RSS measurement, identical stdout asserted on all 50 benchmarks):

- **JIT enabled:** **`2.07x–30.85x` faster** and **strictly lighter RSS** (`50/50` passing)
- **No-JIT (`PERLRS_NO_JIT=1`, pure bytecode VM):** **`2.05x+` faster** and **strictly lighter RSS** (`50/50` passing)
- **Hairy stress suite (`benchmarks/stress/run.sh`, 25 workloads incl. `fork`, pipes, TCP/Unix sockets, C3 MRO, `tie`, `overload`, UTF-8, CLI):** **`25/25` PASS**
- **Iconic classic Perl benchmarks (`benchmarks/classics/run.sh`, 20 workloads: Mandelbrot, FFT, Raytracer, Sudoku, Life, Brainfuck, BioPerl DNA, Apache logs, Markov, Markdown, JSON, SQL, LZW, Huffman, RSA/Sieve, Dijkstra, N-body, Lisp):** **`20/20` EXACT PARITY** (`1.32x` geomean speedup, `1.10x` lighter RSS; Mandelbrot **12.03x**)
- **Boundary gauntlet (`benchmarks/boundaries/run.sh`, 20 escalating stages under 8 s / 1 GB RSS guardrails):** **`perlrs` 20/20 survived** vs **`perl v5.34.1` 4/20** (`16/20` classic Perl 5 cliffs broken: `> 355x–412x` on ReDoS, `> 131x–193x` less RAM on cyclic leaks, `> 10.6x–31.9x` on Int/FP/Collatz compute). Full tables in [`benchmarks/README.md`](benchmarks/README.md).

| Workload | `perlrs` | `perl v5.34.1` | Speedup | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Numeric loop (`1..20M`, ARM64 JIT) | `0.0097s` | `0.2993s` | **30.85x** | `3.52 MB` vs `3.69 MB` (`1.05x`) |
| Cyclic graph (400k cycles) | `0.0272s` | `0.0891s` | **3.28x** | `7.64 MB` vs `195.75 MB` (**25.62x**) |
| 3-key 3-node ring (250k cycles) | `0.0257s` | `0.1162s` | **4.52x** | `7.67 MB` vs `219.36 MB` (**28.59x**) |
| 33-node ring (5k cycles, tightest of 50) | `0.0116s` | `0.0239s` | **2.07x** | `7.61 MB` vs `38.08 MB` (**5.00x**) |
| CSV one-liner (`-n -a -F,`, 200k lines) | `0.0124s` | `0.0289s` | **2.33x** | `3.77 MB` vs `3.95 MB` (`1.05x`) |
| Log `split / /` (`-n`, 200k lines) | `0.0137s` | `0.0329s` | **2.40x** | `3.77 MB` vs `3.91 MB` (`1.04x`) |
| Capture `s/([a-z]+)(\d+)/$2:$1/g` | `0.0029s` | `0.0066s` | **2.30x** | `3.88 MB` vs `6.88 MB` (**1.77x**) |

*Non-ARM64 / Linux x86_64 benchmarks have not been measured yet.*

## Zero-Leak Cycle GC

Classic Perl 5 relies on pure reference counting, so cyclic references (`$a->{n} = $b; $b->{n} = $a`) and self-referencing closures leak unless manually broken with `Scalar::Util::weaken`.

`perlrs` pairs immediate reference counting (preserving deterministic `DESTROY` execution on scope exit) with a **Bacon-Rajan trial-deletion cycle collector**, an uncapped `O(n)` closed-component fast collector, and generational weak references. Inspect reclamation anytime with `--gc-stats`.

## Honest Parity Status (`Perl/perl5 v5.34.1`)

`perlrs` v0.2.0 is an active, fast Classic Perl 5 runtime—not yet a full drop-in replacement for every C Perl edge case or XS/CPAN module:

| Suite | Status | Notes |
| --- | --- | --- |
| Rust test suite (`unit`, `memory_leaks`, `security`, `differential`, `lib`) | **79/79 PASS** | 49 differential vs `perl v5.34.1`, 8 leak, 11 security (incl. seeded fuzzer), 9 unit, 2 lib |
| Hairy stress suite (`benchmarks/stress/run.sh`, JIT & `--no-jit`) | **25/25 PASS** | 24 `.pl` scripts (incl. `fork`, pipes, TCP/Unix sockets, C3 MRO, `tie`, `overload`) + 14 CLI flag checks |
| Iconic classic Perl benchmarks (`benchmarks/classics/run.sh`) | **20/20 EXACT** | Mandelbrot, FFT, Raytracer, Sudoku, Life, Brainfuck, DNA, Logs, Markdown, JSON, SQL, LZW, Huffman, RSA, N-body, Lisp |
| Boundary gauntlet (`benchmarks/boundaries/run.sh`) | **20/20 SURVIVED** | Classic `perl v5.34.1` survives 4/20 under identical 8 s / 1 GB RSS limits |
| WASM one-liner verification (`scripts/verify-wasm.mjs`) | **26/26 PASS** | Clock import, `--with-disasm`, prime regex, and cycle GC verified |
| Official `t/base` (`Perl/perl5 v5.34.1`) | **9/9 PASS** | `493 ok, 0 fail, 4 skip` (`base/lex.t` 120/120, `base/translate.t` 257/257) |
| Official `t/cmd` (`Perl/perl5 v5.34.1`) | **5/5 PASS** | `87 ok, 0 fail` |
| Official `t/opbasic` (`Perl/perl5 v5.34.1`) | **5/5 PASS** | `13,751 ok, 0 fail` |
| Official `t/` full pure-Perl sweep | 62/517 PASS | 453 fail, 2 timeout; `t/re/re_tests` 1037/1440 (72.0%) |

## Architecture
- **64-bit NaN-boxed `Value` (`src/value.rs`):** Unboxed signed 48-bit integers, IEEE-754 floats, `undef`, inline small strings (`<= 6B`), and heap handles.
- **Register bytecode VM (`src/bytecode.rs`, `src/compiler.rs`, `src/vm.rs`):** Fused `ForIntStep` loops, 4-slot inline `PerlHash::Small`, 15-byte inline hash keys (`MedKeyMap`), and arena-backed string hash maps (`ArenaStrMap`).
- **Cycle-collecting heap (`src/gc.rs`):** Immediate reference counting + Bacon-Rajan cycle collection + deterministic `DESTROY` + generational weak references.
- **Three-tier regex engine (`src/regex_engine.rs`):** SIMD literal `memchr::memmem` finder, anchored-class capture fast path + linear-time `regex`, and `fancy-regex` fallback for backreferences/lookarounds.
- **Optional macOS ARM64 loop JIT (`src/jit.rs`):** Enabled under `#[cfg(all(target_os = "macos", target_arch = "aarch64"))]`; all other targets (and `PERLRS_NO_JIT=1`) run the portable bytecode VM.
- **WebAssembly runtime (`src/platform.rs`, `src/wasm.rs`, `web/`):** Zero-JS-dependency `wasm32-unknown-unknown` binary (~1.1 MB gzipped) running inside a Web Worker with an in-memory `STDIN`/`STDOUT`/`STDERR` sandbox and classic `perldoc` UI.

## Development & Verification
```bash
cargo test -- --test-threads=4
cargo build --release
bash benchmarks/run-all.sh
bash benchmarks/bench.sh --assert-2x
PERLRS_NO_JIT=1 bash benchmarks/bench.sh --assert-2x
bash benchmarks/classics/run.sh
bash benchmarks/boundaries/run.sh
bash benchmarks/stress/run.sh
PERLRS_NO_JIT=1 bash benchmarks/stress/run.sh --no-jit
bash scripts/parity.sh --gate

# WebAssembly build, verification, and local preview
./scripts/build-wasm.sh
node scripts/verify-wasm.mjs
python3 -m http.server 8765 --directory web
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md) for more details.

## License
[MIT](LICENSE) © 2026 Yuri Neves Silveira
