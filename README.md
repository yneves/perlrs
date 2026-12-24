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

- **JIT enabled:** **`2.17x–36.83x` faster** and **strictly lighter RSS** (`50/50` passing)
- **No-JIT (`PERLRS_NO_JIT=1`, pure bytecode VM):** **`2.18x–5.17x` faster** and **strictly lighter RSS** (`50/50` passing)
- **Hairy stress suite (`benchmarks/stress/run.sh`, 25 workloads incl. `fork`, pipes, TCP/Unix sockets, C3 MRO, `tie`, `overload`, UTF-8, CLI):** **`25/25` PASS (JIT) & `25/25` PASS (`--no-jit`)**
- **Iconic classic Perl benchmarks (`benchmarks/classics/run.sh`, 25 workloads: Mandelbrot, Spectral-Norm/MatMul, FFT, Raytracer, Wolfenstein DDA, Sudoku, Connect-4, Aho-Corasick, Perl-to-C, Life, Brainfuck, BioPerl DNA, Apache logs, Markov, Markdown, JSON, SQL, LZW, Huffman, RSA/Sieve, Dijkstra, N-body, Lisp):** **`25/25` EXACT PARITY** (`1.54x` geomean speedup, `1.15x` lighter RSS; Mandelbrot **6.94x**, Spectral-Norm/MatMul **10.06x**)
- **Boundary gauntlet (`benchmarks/boundaries/run.sh`, 25 escalating stages under 8 s / 1 GB RSS guardrails):** **`perlrs` 25/25 survived** vs **`perl v5.34.1` 4/25** (`21/25` classic Perl 5 cliffs broken: up to `> 397.0x` on ReDoS, up to `> 181.5x` less RAM on cyclic leaks, up to `> 30.4x` on Int/FP/Collatz/Nilakantha compute). Full tables in [`benchmarks/README.md`](benchmarks/README.md).

| Workload | `perlrs` | `perl v5.34.1` | Speedup | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Numeric loop (`1..20M`, ARM64 JIT) | `0.0078s` | `0.2886s` | **36.83x** | `3.47 MB` vs `3.72 MB` (`1.07x`) |
| Cyclic graph (400k cycles) | `0.0236s` | `0.0872s` | **3.70x** | `7.48 MB` vs `195.67 MB` (**26.14x**) |
| 3-key 3-node ring (250k cycles) | `0.0221s` | `0.1159s` | **5.25x** | `7.50 MB` vs `219.33 MB` (**29.24x**) |
| Tightest of 50 (`B6_33node_ring`) | `0.0107s` | `0.0232s` | **2.17x** | `7.55 MB` vs `38.09 MB` (**5.05x**) |
| CSV one-liner (`-n -a -F,`, 200k lines) | `0.0116s` | `0.0287s` | **2.47x** | `3.70 MB` vs `3.91 MB` (`1.05x`) |
| Log `split / /` (`-n`, 200k lines) | `0.0131s` | `0.0328s` | **2.50x** | `3.69 MB` vs `3.89 MB` (`1.05x`) |
| Capture `s/([a-z]+)(\d+)/$2:$1/g` | `0.0027s` | `0.0062s` | **2.32x** | `3.81 MB` vs `6.84 MB` (**1.79x**) |

*Non-ARM64 / Linux x86_64 benchmarks have not been measured yet.*

## Zero-Leak Cycle GC

Classic Perl 5 relies on pure reference counting, so cyclic references (`$a->{n} = $b; $b->{n} = $a`) and self-referencing closures leak unless manually broken with `Scalar::Util::weaken`.

`perlrs` pairs immediate reference counting (preserving deterministic `DESTROY` execution on scope exit) with a **Bacon-Rajan trial-deletion cycle collector**, an uncapped `O(n)` closed-component fast collector, and generational weak references. Inspect reclamation anytime with `--gc-stats`.

## Honest Parity Status (`Perl/perl5 v5.34.1`)

`perlrs` v0.2.0 is an active, fast Classic Perl 5 runtime—not yet a full drop-in replacement for every C Perl edge case or XS/CPAN module:

| Suite | Status | Notes |
| --- | --- | --- |
| Rust test suite (`unit`, `memory_leaks`, `security`, `differential`, `lib`) | **86/86 PASS** | 56 differential vs `perl v5.34.1`, 8 leak, 11 security (incl. seeded fuzzer), 9 unit, 2 lib (`-D warnings`) |
| Hairy stress suite (`benchmarks/stress/run.sh`, JIT & `--no-jit`) | **25/25 PASS** | 24 `.pl` scripts (incl. `fork`, pipes, TCP/Unix sockets, C3 MRO, `tie`, `overload`) + 14 CLI flag checks |
| Iconic classic Perl benchmarks (`benchmarks/classics/run.sh`) | **25/25 EXACT** | Mandelbrot, Spectral-Norm/MatMul, FFT, Raytracer, Wolf3D, Sudoku, Connect-4, Aho-Corasick, Perl-to-C, JSON, SQL, DNA, Lisp |
| Boundary gauntlet (`benchmarks/boundaries/run.sh`) | **25/25 SURVIVED** | Classic `perl v5.34.1` survives 4/25 under identical 8 s / 1 GB RSS limits (21/25 cliffs broken) |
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
