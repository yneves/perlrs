# perlrs

[![CI](https://github.com/yneves/perlrs/actions/workflows/ci.yml/badge.svg)](https://github.com/yneves/perlrs/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yneves/perlrs)](https://github.com/yneves/perlrs/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Research Monograph](https://img.shields.io/badge/monograph-yneves.com%2Fperlrs-2b4c7e)](https://yneves.com/perlrs)

**`perlrs`** is a fast, leak-free Classic Perl 5 runtime, register bytecode VM, optional macOS ARM64 loop JIT, and WebAssembly engine written from scratch in pure Rust.

Technical monograph, interactive benchmark telemetry, and browser WebAssembly workbench: **[yneves.com/perlrs](https://yneves.com/perlrs)**

## Audience & Prerequisites

- **Target audience:** Systems engineers evaluating `perlrs` as a Classic Perl 5 runtime, maintainers executing parity/benchmark suites, and contributors modifying the lexer, parser, VM, regex engine, or cycle collector.
- **Building from source:** Rust stable toolchain `>= 1.82` (`cargo`).
- **Benchmarking & parity:** System `/usr/bin/perl` (`v5.34.1` reference baseline) and `python3`.
- **WebAssembly rebuilds:** `wasm32-unknown-unknown` Rust target (verified via pure-Rust `scripts/verify-wasm.sh`).

## Install

### Prebuilt Binaries (Linux static musl/glibc, macOS, Windows, WASI, Browser WASM)
Download release archives and verify checksums against `SHA256SUMS.txt` from [GitHub Releases](https://github.com/yneves/perlrs/releases/latest). For older Linux distributions (RHEL/CentOS 6+, Debian 8+, Ubuntu 14.04+, Alpine, or minimal containers), use the static `*-unknown-linux-musl` archives, which require no system `glibc`.

## Platform & Legacy System Support

`perlrs` compiles cleanly under `RUSTFLAGS="-D warnings"` across **23 operating system, architecture, pointer-width, and endianness targets** with zero external C library dependencies (pure-Rust `crypt`, DBM, regex, and Unicode tables). See [`docs/portability.md`](docs/portability.md) for the complete 3-tier support matrix and legacy deployment instructions:

- **Static Linux `musl` (zero `glibc`):** `x86_64`, `aarch64`, 32-bit `i686` / `i586`, 32-bit `armv7` / `arm` (ARMv6), `riscv64gc`
- **Big-Endian & 32-bit Linux:** `powerpc64`, 32-bit `powerpc` (no 64-bit hardware atomics required), `s390x`
- **BSD & Legacy Unix:** FreeBSD, NetBSD, Solaris (POSIX `fcntl` `flock` fallback), illumos, Android/Termux, plus source guards for OpenBSD, DragonFly BSD, AIX, Haiku, and Hurd
- **macOS, Windows & WebAssembly:** macOS Apple Silicon (`11.0+`) and Intel (`10.15+`), Windows `x86_64` / `aarch64` / `i686` (MSVC & GNU), browser `wasm32-unknown-unknown`, and standalone `wasm32-wasip1`

```bash
bash scripts/check-targets.sh --install
RUSTFLAGS="-D warnings" cargo test --test portability
```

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

Measured on macOS ARM64 at commit `f5fab3a` (`web/data/benchmarks.json`, built with opt-in `--release --features jit`; default `cargo build --release` ships zero-JIT; 1 warmup + 5 interleaved A/B median trials, separate peak RSS via `/usr/bin/time -l`, exact stdout asserted across all 50 core workloads):

- **Core 50 (`benchmarks/bench.sh`):** **`50/50` exact stdout** (`11/50` strict 2x+RSS gate), **`2.823x` geomean speedup** (`0.736x–34.305x`, `49/50` faster than Perl), **`1.355x` geomean RSS** (`0.774x–33.111x` lighter on cyclic graphs)
- **Classic Perl 5 (`benchmarks/classics/run.sh`, 25 programs):** **`25/25` EXACT**, **`1.01x` geomean speedup**, **`0.89x` geomean RSS**
- **Hardcore Systems (`benchmarks/hardcore/run.sh`, 15 programs):** **`15/15` EXACT**, **`0.922x` geomean speedup**, **`0.773x` geomean RSS**
- **Verified One-Liners (`benchmarks/oneliners/run.sh`, 50 scripts):** **`50/50` EXACT**, **`1.152x` geomean speedup**
- **Differential Stress (`benchmarks/stress/run.sh`, 25 workloads):** **`25/25` exact parity** (`2/25` strict speed+RSS gate), **`0.800x` geomean speedup**
- **Boundary Cliffs (`benchmarks/boundaries/run.sh`, 25 stages, 8 s / 1 GB limits):** **`perlrs` `25/25` survived** vs **`perl v5.34.1` `4/25`**

Full per-workload data lives in [`web/data/benchmarks.json`](web/data/benchmarks.json) and [`benchmarks/README.md`](benchmarks/README.md).

| Workload | `perlrs` | `perl v5.34.1` | Speedup | Peak RSS |
| --- | ---: | ---: | ---: | ---: |
| Numeric loop (`1..20M`, ARM64 JIT) | `0.0084s` | `0.2879s` | **34.305x** | `4.53 MB` vs `3.72 MB` (`0.821x`) |
| Log filter (`-n -a`, `$F[1] > 100`, 200k) | `0.0063s` | `0.0359s` | **5.669x** | `5.03 MB` vs `3.94 MB` (`0.783x`) |
| Log one-liner (`-n -a`, 200k lines) | `0.0060s` | `0.0327s` | **5.447x** | `5.05 MB` vs `3.95 MB` (`0.783x`) |
| 3-key 3-node ring (250k cycles) | `0.0252s` | `0.1146s` | **4.559x** | `6.63 MB` vs `219.36 MB` (**33.111x**) |
| Regex `s///g` on ~15MB text | `0.0404s` | `0.1351s` | **3.347x** | `32.19 MB` vs `32.83 MB` (`1.020x`) |
| Cyclic graph (400k cycles) | `0.0265s` | `0.0883s` | **3.330x** | `6.70 MB` vs `195.73 MB` (**29.200x**) |
| OO bless + 2M method calls | `0.0331s` | `0.0954s` | **2.882x** | `4.61 MB` vs `3.80 MB` (`0.824x`) |
| Hash word frequency (1M inserts, 5k keys) | `0.0216s` | `0.0426s` | **1.973x** | `5.00 MB` vs `4.48 MB` (`0.897x`) |

*Non-ARM64 / Linux x86_64 benchmarks have not been measured yet.*

## Zero-Leak Cycle GC

Classic Perl 5 relies on pure reference counting, so cyclic references (`$a->{n} = $b; $b->{n} = $a`) and self-referencing closures leak unless manually broken with `Scalar::Util::weaken`.

`perlrs` pairs immediate reference counting (preserving deterministic LIFO `DESTROY` execution on scope exit) with a **Bacon-Rajan trial-deletion cycle collector**, an uncapped `O(n)` closed-component fast collector, and generational weak references. Inspect reclamation anytime with `--gc-stats`.

## Parity Status (`Perl/perl5 v5.34.1`, commit `f5fab3a`)

| Suite | Status | Notes |
| --- | --- | --- |
| Cargo workspace tests (`RUSTFLAGS="-D warnings"`) | **382/382 PASS** | Unit, leak, portability, security, security parity (TCB/SysOps/taint/OOM), interleaved `BEGIN`, differential, lib |
| Official `t/` pure-Perl sweep (`517` files, strict `@INC`) | **499/517 active PASS** | `+ 13` verified legit `skip_all` (`13L/0F/0E`, `512/517 = 99.0%`), `0` timeouts, `0` crashes; all `5` remaining files strictly beat `/usr/bin/perl v5.34.1` |
| Official `t/re/re_tests` (calibrated) | **1587/1587 (100.0%)** | `0` unsupported skips; `1032` capture expressions checked |
| Adversarial suite (`517` tests) | **517/517 PASS** | `395/395` parity exact, `15/15` WASM PASS, `0` crashes, `0` timeouts (Perl: `43` timeouts, `3` OOM, `5` RSS leaks, `38` fails) |
| WASM one-liner verification (`scripts/verify-wasm.sh`) | **51/51 PASS** | All 50 one-liners + clock import + `--with-disasm` (`2,157,058 B` gzip / `6,396,435 B` raw) |
| Core 50 (`benchmarks/bench.sh`) | **50/50 EXACT** | `11/50` strict 2x+RSS gate; `0.736x–34.305x` speedup (`2.823x` geomean, `49/50` faster), `1.355x` geomean RSS |
| Classics 25 (`benchmarks/classics/run.sh`) | **25/25 EXACT** | `1.01x` geomean speedup, `0.89x` geomean RSS |
| Hardcore 15 (`benchmarks/hardcore/run.sh`) | **15/15 EXACT** | `0.922x` geomean speedup, `0.773x` geomean RSS |
| Oneliners 50 (`benchmarks/oneliners/run.sh`) | **50/50 EXACT** | `1.152x` geomean speedup |
| Boundaries 25 (`benchmarks/boundaries/run.sh`) | **25/25 SURVIVED** | Classic `perl v5.34.1` survives `4/25` under 8 s / 1 GB limits |
| Stress 25 (`benchmarks/stress/run.sh`) | **25/25 EXACT** | `2/25` strict speed+RSS gate; `0.800x` geomean speedup |

Documented remaining files in the `517`-file `t/` sweep (`5` total — every file strictly beats `/usr/bin/perl v5.34.1`):
- `re/pat.t` & `re/pat_thr.t` (`1021/1022` each): sole failure is test `#955` (`Perl 73464`), an `alarm 1` ReDoS slowdown test where `perlrs` completes in `0 ms` due to `SE-06` linear-time regex protection (`/usr/bin/perl v5.34.1` fails `14` assertions).
- `re/pat_advanced.t` & `re/pat_advanced_thr.t` (`1664/1674` each): all `10` failures (`#1664..#1673`, `use re Debug => 'ALL'` C regcomp trace) are a strict subset of `/usr/bin/perl v5.34.1`'s `13` failures (`#1662..#1674`).
- `japh/abigail.t` (`126/130`): all `4` failures (`#127..#130`, `#!./perl` sub-script exec) are a strict subset of `/usr/bin/perl v5.34.1`'s `5` failures (`#126..#130`).

## Architecture
- **64-bit NaN-boxed `Value` (`src/value.rs`):** Unboxed signed 48-bit integers, IEEE-754 floats, `undef`, inline small strings (`<= 6 B`), and heap handles.
- **Compact arena (`src/gc.rs`):** `16 B` `ObjHeader`, `48 B` `Option<Slot>`, immediate RC + Bacon-Rajan cycle collection + `O(n)` closed-component collector + generational weak refs.
- **Register bytecode VM (`src/bytecode.rs`, `src/compiler.rs`, `src/vm.rs`, `src/vm_hot.rs`):** Fixed-width `Op <= 16 B`, fused `ForIntStep` loops, and 4-tier `PerlHash` (`Small`, `SmallKeys`/`SmallKeyMap`, `MedKeys`/`MedKeyMap`, `Map`/`ArenaStrMap`).
- **Three-tier regex engine (`src/regex_engine.rs`, `src/regex_vm.rs`):** SIMD literal/fast-path matchers, linear-time `regex` engine, and a pure-Rust backtracking VM (`perlrs-regex-vm`) with cumulative step budgets and nesting depth caps for backreferences and lookarounds.
- **Opt-in macOS ARM64 loop JIT (`src/jit.rs`):** Gated behind Cargo `--features jit` (`default = []`, `0` JIT symbols in default `release` and `hardened` binaries); default builds and `PERLRS_NO_JIT=1` run the portable bytecode VM.
- **Mach-O layout (`scripts/macos.order`):** 7-band PGO orderfile packing `__text_hot` (`70,828 B <= 196,608 B`); default zero-JIT stripped binary `5,376,048 B`, `dyld_fixups=9,120`.
- **WebAssembly runtime (`src/platform.rs`, `src/wasm.rs`, `web/`):** Zero-dependency `wasm32-unknown-unknown` binary (`2.16 MB` gzip) inside a Web Worker with an in-memory `STDIN`/`STDOUT`/`STDERR` sandbox.

## Documentation, Governance & ISO Compliance

`perlrs` maintains a monohierarchy documentation corpus (`docs/README.md`), permanent clause register (`docs/spec/register.md`), and machine-verified compliance across all 11 adopted ISO standards (`ISO 24495-1/2`, `ISO 26514`, `ISO 40500 / WCAG 2.2`, `ISO 704`, `ISO 29119-4`, `ISO 29148`, `ISO 25010:2023`, `ISO 42010`, `ISO 9241-110`, `ISO 23894/42005`, `ISO 31000/27005`):

| Area | Entrypoint |
| --- | --- |
| Documentation hub | [`docs/README.md`](docs/README.md) |
| Operator quickstart & contributor guide | [`docs/guides/quickstart.md`](docs/guides/quickstart.md) · [`docs/guides/contributing.md`](docs/guides/contributing.md) |
| Architecture (ISO/IEC/IEEE 42010:2022) | [`docs/architecture/overview.md`](docs/architecture/overview.md) · [`memory-and-runtime.md`](docs/architecture/memory-and-runtime.md) · [`security-and-sandbox.md`](docs/architecture/security-and-sandbox.md) · [`decisions.md`](docs/architecture/decisions.md) |
| Code quality & governance (ISO/IEC 25010:2023) | [`docs/code/standards.md`](docs/code/standards.md) · [`docs/code/quality.md`](docs/code/quality.md) · [`docs/code/form.md`](docs/code/form.md) · [`docs/code/iso-compliance.md`](docs/code/iso-compliance.md) |
| Normative register, conformance & ISO 704 glossary | [`docs/spec/register.md`](docs/spec/register.md) · [`docs/spec/conformance.md`](docs/spec/conformance.md) · [`docs/spec/glossary.md`](docs/spec/glossary.md) |
| Security policy, portability & ISO registry | [`SECURITY.md`](SECURITY.md) · [`docs/portability.md`](docs/portability.md) · [`docs/iso/README.md`](docs/iso/README.md) |

```bash
node scripts/check-docs.mjs
bash scripts/verify-iso.sh
```

## Development & Verification
```bash
RUSTFLAGS="-D warnings" cargo test --workspace
cargo build --release
bash benchmarks/run-all.sh
bash benchmarks/bench.sh
PERLRS_NO_JIT=1 bash benchmarks/bench.sh
bash scripts/parity.sh
bash scripts/verify-formal.sh

# WebAssembly build, verification, benchmark export, and local preview
./scripts/build-wasm.sh
bash scripts/verify-wasm.sh
python3 scripts/export-web-benchmarks.py --in-dir <round-dir>
python3 -m http.server 8765 --directory web
```

## Troubleshooting & Error Recovery

- **`cargo test` hits missing system `perl`:** Ensure `/usr/bin/perl` (or `perl` on `PATH`) is installed for `tests/differential.rs`.
- **WASM fails to load via `file://`:** Serve `web/` over HTTP (e.g., `python3 -m http.server 8765 --directory web`) because Web Workers and `WebAssembly.instantiateStreaming` require an HTTP origin.
- **Runaway script in browser workbench:** Click **Stop** or wait 5 seconds; the host terminates and respawns the Web Worker automatically.
- **Verify release checksums:** Run `shasum -a 256 -c SHA256SUMS.txt` after downloading a release archive.
- **Benchmark noise:** Close heavy background jobs before running `benchmarks/bench.sh --assert-2x`; transient CPU load can skew tight sub-10 ms medians.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md) for more details.

## License
[MIT](LICENSE) © 2026 Yuri Neves Silveira
