# perlrs

[![CI](https://github.com/yneves/perlrs/actions/workflows/ci.yml/badge.svg)](https://github.com/yneves/perlrs/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yneves/perlrs)](https://github.com/yneves/perlrs/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Live Playground](https://img.shields.io/badge/playground-yneves.com%2Fperlrs-2b4c7e)](https://yneves.com/perlrs)

**`perlrs`** is a fast, leak-free Classic Perl 5 runtime, bytecode VM, optional macOS ARM64 loop JIT, and WebAssembly engine written from scratch in pure Rust.

Try it directly in your browser (classic `perldoc` UI + 50 verified Perl one-liners): **[yneves.com/perlrs](https://yneves.com/perlrs)**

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

- **JIT enabled:** **`2.06x–33.93x` faster** and **strictly lighter RSS** (`50/50` passing)
- **No-JIT (`PERLRS_NO_JIT=1`, pure bytecode VM):** **`2.12x–5.24x` faster** and **strictly lighter RSS** (`50/50` passing)
- **Differential stress suite (`benchmarks/stress/run.sh`, 25 workloads incl. `fork`, pipes, TCP/Unix sockets, C3 MRO, `tie`, `overload`, UTF-8, CLI):** **`25/25` PASS (JIT) & `25/25` PASS (`--no-jit`)**
- **Classic Perl 5 benchmarks (`benchmarks/classics/run.sh`, 25 workloads: Mandelbrot, Spectral-Norm/MatMul, FFT, Raytracer, Wolfenstein DDA, Sudoku, Connect-4, Aho-Corasick, Perl-to-C, Life, Brainfuck, BioPerl DNA, Apache logs, Markov, Markdown, JSON, SQL, LZW, Huffman, RSA/Sieve, Dijkstra, N-body, Lisp):** **`25/25` `stdout`+rc EXACT & `25/25` FASTER** (`1.74x` JIT / `1.60x` `--no-jit` geomean speedup, `1.18x` lighter geomean RSS; Mandelbrot **6.99x**, Spectral-Norm/MatMul **9.27x**)
- **Boundary stress suite (`benchmarks/boundaries/run.sh`, 25 escalating stages under 8 s / 1 GB RSS guardrails):** **`perlrs` 25/25 survived** vs **`perl v5.34.1` 4/25** (`21/25` classic Perl 5 runtime/memory cliffs surpassed: up to `> 421.5x` on ReDoS, up to `> 203.0x` less RAM on cyclic leaks, up to `> 31.1x` on Int/FP/Collatz/Nilakantha compute). Full tables in [`benchmarks/README.md`](benchmarks/README.md).

| Workload | `perlrs` | `perl v5.34.1` | Speedup | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Numeric loop (`1..20M`, ARM64 JIT) | `0.0085s` | `0.2882s` | **33.93x** | `3.39 MB` vs `3.73 MB` (`1.10x`) |
| Cyclic graph (400k cycles) | `0.0239s` | `0.0898s` | **3.76x** | `7.44 MB` vs `195.67 MB` (**26.31x**) |
| 3-key 3-node ring (250k cycles) | `0.0223s` | `0.1170s` | **5.24x** | `7.44 MB` vs `219.38 MB` (**29.50x**) |
| Tightest of 50 (`B2_dyn_prefix_var`) | `0.0087s` | `0.0179s` | **2.06x** | `4.00 MB` vs `4.44 MB` (`1.11x`) |
| CSV one-liner (`-n -a -F,`, 200k lines) | `0.0127s` | `0.0297s` | **2.34x** | `3.73 MB` vs `3.89 MB` (`1.04x`) |
| Log `split / /` (`-n`, 200k lines) | `0.0139s` | `0.0326s` | **2.35x** | `3.75 MB` vs `3.91 MB` (`1.04x`) |
| Capture `s/([a-z]+)(\d+)/$2:$1/g` | `0.0031s` | `0.0065s` | **2.07x** | `3.88 MB` vs `6.81 MB` (**1.76x**) |

*Non-ARM64 / Linux x86_64 benchmarks have not been measured yet.*

## Zero-Leak Cycle GC

Classic Perl 5 relies on pure reference counting, so cyclic references (`$a->{n} = $b; $b->{n} = $a`) and self-referencing closures leak unless manually broken with `Scalar::Util::weaken`.

`perlrs` pairs immediate reference counting (preserving deterministic `DESTROY` execution on scope exit) with a **Bacon-Rajan trial-deletion cycle collector**, an uncapped `O(n)` closed-component fast collector, and generational weak references. Inspect reclamation anytime with `--gc-stats`.

## Honest Parity Status (`Perl/perl5 v5.34.1`)

`perlrs` v0.3.0 is an active, fast Classic Perl 5 runtime—not yet a full drop-in replacement for every C Perl edge case or XS/CPAN module:

| Suite | Status | Notes |
| --- | --- | --- |
| Rust test suite (`unit`, `memory_leaks`, `security`, `differential`, `lib`) | **93/93 PASS** | 60 differential vs `perl v5.34.1`, 8 leak, 12 security (incl. fuzzer, SysV shm & msgrcv bounds), 9 unit, 4 lib (`-D warnings`) |
| `perlfunc.pod` builtin coverage (`Perl/perl5 v5.34.1`) | **249/249 (100.0%)** | 186 callable `BuiltinId`s + 63 syntax/operator/dedicated-op entries incl. `__SUB__` (`0` missing) |
| Zero-dependency web applications (`examples/01..06`, `examples/bench/run.sh --smoke`) | **14/14 PARITY OK** | 12/12 `--self-test` PASS (`perlrs` + `perl`); **166/166 (100%)** emittable VM ops & **187/187 (100%)** `BuiltinId`s |
| Differential stress suite (`benchmarks/stress/run.sh`, JIT & `--no-jit`) | **25/25 PASS** | 24 `.pl` scripts (incl. `fork`, pipes, TCP/Unix sockets, C3 MRO, `tie`, `overload`) + 14 CLI flag checks |
| Classic Perl 5 benchmarks (`benchmarks/classics/run.sh`) | **25/25 `stdout`+rc EXACT** | Mandelbrot, Spectral-Norm/MatMul, FFT, Raytracer, Wolf3D, Sudoku, Connect-4, Aho-Corasick, Perl-to-C, JSON, SQL, DNA, Lisp |
| Hardcore pure-Perl suite (`benchmarks/hardcore/run.sh`, JIT & `--no-jit`) | **15/15 EXACT** | **`1.45x` JIT / `1.53x` `--no-jit` geomean** (`1.06x` lighter RSS); SHA-256, AES-128-CTR, CHIP-8, Forth, Chess Perft(3), DPLL SAT, Reed-Solomon GF(256), B-Tree (`2.06x`), A* Dungeon, 3D Donut, Tarjan/MaxFlow, NFA, LZ77, PDE/MC, Compiler+VM (`2.95x`) |
| 50 Hardcore & Classic One-Liners (`benchmarks/oneliners/run.sh`) | **50/50 EXACT** | **50/50 faster** (`2.26x` geomean vs `perl v5.34.1`); 3-SAT regex, `(?1)` balanced parens, 1-line Life/BF/Rule 110/8-Queens/Y-Combinator/Quine/JAPHs |
| Boundary stress suite (`benchmarks/boundaries/run.sh`) | **25/25 SURVIVED** | Classic `perl v5.34.1` survives 4/25 under identical 8 s / 1 GB RSS limits (21/25 cliffs surpassed) |
| WASM one-liner verification (`scripts/verify-wasm.mjs`) | **51/51 PASS** | All 50 one-liners + clock import & `--with-disasm` verified in `perlrs.wasm` |
| Official `t/base` (`Perl/perl5 v5.34.1`) | **9/9 PASS** | `493 ok, 0 fail, 4 skip` (`base/lex.t` 120/120, `base/translate.t` 257/257) |
| Official `t/cmd` (`Perl/perl5 v5.34.1`) | **5/5 PASS** | `87 ok, 0 fail` |
| Official `t/opbasic` (`Perl/perl5 v5.34.1`) | **5/5 PASS** | `13,751 ok, 0 fail` |
| Official `t/re/re_tests` (`Perl/perl5 v5.34.1`, calibrated) | **1440/1440 (100.0%)** | Exact parity vs `perl v5.34.1` (`1440/1440`, 924 capture exprs checked) |
| Official `t/` full pure-Perl sweep (`517` files) | **95/517 active (18.4%)** | `+ 98` `1..0 # Skip` (`193/517` = `37.3%` non-fail; `306` fail, `18` timeout; `mro` 45/73 active) |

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
