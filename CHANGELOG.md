# Changelog

All notable changes to `perlrs` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-24

### Added
- **Hardcore Zero-Dependency Pure-Perl Suite (`benchmarks/hardcore/run.sh`, 15 workloads):** Pure-Perl FIPS 180-4 SHA-256 + PoW, FIPS-197 AES-128-CTR, CHIP-8 CPU emulator, Forth compiler & VM, Chess 0x88 Perft(3), DPLL SAT solver, GF(256) Reed-Solomon 5-byte ECC, Order-16 B-Tree storage engine, BSP Dungeon + A* + LOS, 3D ASCII Donut Z-buffer rasterizer, Tarjan SCC + Edmonds-Karp Max-Flow, Thompson NFA regex engine, LZ77 hash-chain codec, Black-Scholes Greeks + PDE + Box-Muller Monte Carlo, and Pratt Compiler + Register Bytecode VM — **15/15 `EXACT` parity** (`1.45x` JIT / `1.53x` `--no-jit` geomean speedup, `1.06x` lighter RSS).
- **50 Hardcore & Classic One-Liners (`benchmarks/oneliners/run.sh`, `web/oneliners.js`, `scripts/verify-wasm.mjs`):** Doubled the playground & CLI one-liner catalog from 25 to **50** (NP-complete 3-SAT regex, recursive `(?1)` balanced parens & palindromes, Rule 110, 1-line Life, Brainfuck VM, 8-Queens, Z/Y-combinator, Base64, RPN, Levenshtein, Quine, `formline`, `given`/`when`) — **50/50 `EXACT`** & **50/50 faster (`2.26x` geomean)** vs `perl v5.34.1`, **51/51 PASS** in `perlrs.wasm`.
- **100% `perlfunc.pod` (249/249), 100% `re_tests` (1440/1440), & 6 Zero-Dep Web/Systems Apps (`examples/01..06`):** 100% coverage of emittable VM ops (`166/166`) and `BuiltinId`s (`187/187`).

### Fixed & Optimized
- **Eliminated $O(V^2)$ Cycle-GC Cliff on Live Trees (`src/gc.rs`):** Bounded `try_collect_closed_scc` probe size and added miss bailouts to linear Bacon-Rajan Phase 1–3 (`08_btree_storage_engine.pl`: `6.00s` → `0.126s`, **45× faster** / `2.06x` vs C `perl`).
- **Eliminated $O(N^2)$ `substr` & `AppendStr` Rescans (`src/gc.rs`, `src/vm.rs`, `src/builtins.rs`):** Preserved `ascii_state` on in-place appends and added a per-slot invalidated UTF-8/Latin-1 cursor cache (`13_lz77` `0.39x → 1.04x`, `02_aes128` `0.66x → 1.24x`).
- **Zero-Alloc Non-Mutating Sub Args, `split //`, & `HashSetConst` (`src/bytecode.rs`, `src/compiler.rs`, `src/vm.rs`, `src/builtins.rs`):** Bypassed `HeapObj::LvalueElem` allocation when no sub or native writes through `@_`, added zero-alloc `split //, $str` fast paths, widened `sub_ic` to 32 slots, and handled `> 6`-byte keys in fast-loop `Op::HashSetConst`.
- **Parity Fixes (`src/compiler.rs`, `src/vm.rs`, `src/jit.rs`):** Fixed `$arr[$undef] = $v` colliding with `$#arr = $v` sentinel, implemented 2- and 3-arg lvalue `substr($s, $off [, $len]) = $rep`, and fixed `wasm32` unused-var warning.

## [0.3.0] - 2026-12-24

### Added
- **125-Workload Benchmark Suite Organization (`benchmarks/`):** Consolidated all suites under `benchmarks/run-all.sh` (50 Core micro/macro + 25 Classic Workloads + 25 Boundary Stress + 25 Differential Stress).
  - **Core 50 (`benchmarks/bench.sh --assert-2x`):** **50/50 PASS** on JIT (**`2.17x–36.83x`** faster) and `PERLRS_NO_JIT=1` (**`2.18x–5.17x`** faster), strictly lighter peak RSS on every workload.
  - **Classic Workloads 25 (`benchmarks/classics/run.sh`):** **25/25 EXACT PARITY** (`1.54x` geomean speedup, `1.15x` lighter geomean RSS; `25_spectral_norm_and_matmul.pl` **10.06x**, `01_mandelbrot_ascii.pl` **6.94x**, `18_cooley_tukey_fft.pl` **2.62x**, `20_rsa_miller_rabin_sieve.pl` **2.18x**, `02_conway_life_torus.pl` **2.15x**).
  - **Boundary Stress 25 (`benchmarks/boundaries/run.sh`):** Under identical 8 s / 1 GB RSS limits, **`perlrs` survives 25/25** while **`perl v5.34.1` survives 4/25** (**21/25** classic Perl 5 runtime/memory cliffs surpassed: up to `> 397.0x` on ReDoS, up to `> 181.5x` less RAM on cyclic leaks, up to `> 30.4x` on 1B numeric compute).
  - **Differential Stress 25 (`benchmarks/stress/run.sh`):** **25/25 PASS** on JIT (`1.47x` geomean) and `--no-jit` (`1.47x` geomean).
- **ARM64 Float & Integer Loop JIT (`src/jit.rs`):** Added native `FloatForLoop`, `FloatWhileLoop`, and expanded `IntLoop` JIT tiers on macOS ARM64 with deopt, `false_mask`, and `undef_mask` guards.
- **Tests:** Expanded Rust test suite to **86/86 PASS** (`56` differential vs `perl v5.34.1`, `8` memory_leaks, `11` security, `9` unit_core, `2` lib) under `-D warnings`, plus **26/26 PASS** WASM verification.

### Fixed
- **NaN Truthiness Parity (`src/value.rs`):** Matched classic Perl 5 (`NaN` is truthy) consistently across both the bytecode VM and the ARM64 Float JIT.
- **Portable `ForIntStep` `INT48` Overflow Safety (`src/vm.rs`):** Separated accumulator vs index overflow checks so `PERLRS_NO_JIT=1` never wraps `INT48_MAX`/`INT48_MIN` loop indices.
- **Bacon-Rajan Cycle Collector (`src/gc.rs`):** Fixed UAF edge case, reused `purple_roots` buffer capacity across waves, and gated `prune_dead_purple_roots()` at 25% of `cycle_threshold` to eliminate quadratic ring-GC thrashing.
- **Release Profile (`Cargo.toml`):** Tuned `opt-level = 2`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, and `panic = "abort"` for lower binary footprint and RSS.

## [0.2.0] - 2026-12-24

### Added
- **Milestone 1 Core Parity (100%):** Official `Perl/perl5 v5.34.1` `t/base` **9/9** (`493 ok, 0 fail, 4 skip`), `t/cmd` **5/5** (`87 ok, 0 fail`), and `t/opbasic` **5/5** (`13,751 ok, 0 fail`). Full pure-Perl core sweep improved from `52/517` to **`62/517`** and `t/re/re_tests` from `973/1440` to **`1037/1440` (72.0%)**.
- **Expanded Differential Stress Suite (`scripts/stress/`, `scripts/stress-compare.sh`):** 25 comprehensive head-to-head workloads (24 `.pl` scripts + 14-check CLI streaming flag suite) covering operators, grammar/prototypes/attributes, regex/Unicode, C3 MRO/OO/`tie`, closures/`DESTROY`/unwinding, `pack`/`unpack`/`vec`, I/O/pipes/`dup`/`select`/signals, UTF-8/`bytes`, overloading/typeglobs/symtab, `eval`/exceptions/`caller`/`wantarray`, pathological fuzz/perf/memory, and multi-process `fork`, pipes/IPC, and TCP/Unix sockets — **25/25 PASS** on both JIT (`geomean=1.42x`) and `--no-jit` (`geomean=1.43x`), all `>= 1.04x` faster and `>= 1.00x` RSS vs `perl v5.34.1` (`09_cyclic_gc_torture.pl` verifies `destroyed_gt0=1` at `12.84 MB` vs `140.55 MB` = `10.94x` lighter).
- **Security Hardening (`tests/security.rs`, 11 tests):** Uniform `expr_depth <= 128` parser guard (incl. chained derefs), strictly bounded regex compilation/backtracking failing closed on `CompiledTooBig`, `TB-04` `CodeEval` gating via `extract_pure_code_eval` in `CompiledRegex::compile_static` (rejecting non-pure and dynamic `(?{...})`/`(??{...})`), `CompiledLoop::run` slice-length bounds checks, synchronous pipe `Child` reaping on `close()` and lexical `Drop` (clearing temp `fh_reg`), and deterministic 520-iteration seeded mutation fuzzing across `Parser`/`Compiler`/`CompiledRegex`/`unpack`.
- **Language, Runtime & POSIX Coverage:** Lexical `{ package ... }` scoping, `our`, `BEGIN`/`use`, `local` restoration and LIFO `DESTROY` unwinding across `eval`/`die`, `state`, 4-arg `substr` lvalues, `splice`, `goto &sub`, `%h{@k}`/`%a[@i]` KV slices, slice lvalues & `delete` slices, `each` reset on `keys`, blessing coderefs, `<<~` delimiter-indent heredocs, list-context `x`, `s///ge` lexical capture, `s///ee`, `%+`/`%-`/`\k<name>`, possessive quantifiers, composed `/mx` `qr//`, per-scalar `pos_map` with GC pruning, C3 MRO, `TIE*`, `overload`, `%SIG`, `pack`/`unpack` (`B`/`b`, `(n/a*)*`), `vec`, positional `sprintf %N$`, `-00`/`-0777`/`-s`/`-w`/`-E`/`-c` CLI flags, and pure-Rust POSIX `fork`/pipes/sockets/signals (`src/platform.rs`) with `wasm32` stubs.
- **Performance & Memory:** Compact 16-byte `ArenaSlot`/`ObjHeader`, `MiniProg` fast regex tiering, `TwoClassCapture` fast path, and hot-path VM optimizations. Expanded `benchmarks/bench.sh --assert-2x` to **50/50 PASS** on both JIT (`>= 2.07x`) and `PERLRS_NO_JIT=1` (`>= 2.05x`), strictly lighter RSS, 0 stdout mismatches.
- **Tests:** Expanded Rust test suite to **77/77 PASS** (`48` differential, `7` memory_leaks, `11` security, `9` unit_core, `2` lib) and WASM verifier to **26/26 PASS**.

### Fixed
- Fixed Latin-1 decoding in `scripts/parity.sh`, unnumbered TAP `ok - desc` parsing, and deterministic `gzip -nc` output in `scripts/build-wasm.sh`.
- Fixed `eof()` after `seek()`, `map { s///r } <DATA>` post-block `expect_term`, and `m#(.*)/#` comment skipping inside quotelike delimiters.

### Known Limitations
- Full `Perl/perl5 v5.34.1` pure-Perl `t/` sweep is `62/517` passing (`453` fail, `2` timeout); `17/27` sampled `t/op` files still stop on `DynaLoader::boot_DynaLoader`.
- CLI `-T` (taint mode) is currently accepted as a no-op; `-w` uninitialized warnings omit the variable name; single-element `(1) x N` in list context behaves as string repetition.

## [0.1.0] - 2026-12-23

### Added
- From-scratch Classic Perl 5 lexer, parser, compiler, register bytecode VM, builtins, and core stdlib modules (`JSON::PP`, `Time::HiRes`, `POSIX`, `List::Util`, `Scalar::Util`, `Carp`, `Test::More`).
- 64-bit NaN-boxed `Value` representation with inline small strings, 4-entry `PerlHash::Small`, 15-byte inline hash keys (`MedKeyMap`), and arena-backed open-addressed string maps (`ArenaStrMap`).
- Immediate reference counting with deterministic `DESTROY` scheduling, generational weak references, Bacon-Rajan trial-deletion cycle collector, and closed-SCC fast collector.
- Three-tier regex engine combining `memchr::memmem` literal matching, `AnchoredClassCapture` / linear-time `regex`, and `fancy-regex` backtracking for backreferences and lookarounds.
- Optional macOS ARM64 native loop JIT (`src/jit.rs`) alongside portable bytecode execution (`PERLRS_NO_JIT=1`).
- Zero-dependency `wasm32-unknown-unknown` build (`src/platform.rs`, `src/wasm.rs`, `scripts/build-wasm.sh`, `scripts/verify-wasm.mjs`) with in-memory `STDIN`/`STDOUT`/`STDERR`, `--disasm`, `--gc-stats`, and wall-clock time support.
- Classic `perldoc.perl.org`-style interactive WebAssembly playground (`web/`) with 25 verified Perl one-liners, live at [yneves.com/perlrs](https://yneves.com/perlrs).
- Official `Perl/perl5 v5.34.1` parity harness (`scripts/parity.sh`) and 42-workload benchmark suite (`benchmarks/bench.sh --assert-2x`).
- MIT license, GitHub Actions CI (`ci.yml`), and multi-platform release automation (`release.yml`) for macOS, Linux, Windows, and WebAssembly.

### Known Limitations
- Full `Perl/perl5 v5.34.1` pure-Perl `t/` sweep is currently `52/517` passing (`t/base` `8/9`, `t/cmd` `3/5`, `t/re/re_tests` `973/1440`).
- Direct scalar mutation while an in-memory write filehandle (`open my $fh, ">", \$buf`) is open is not yet reflected on subsequent buffered writes.
- Some un-tuned out-of-benchmark patterns (`exists` checks, multi-capture `-n` regexes, conditional leaf methods, `split / /`) still have room to optimize past `2x` speedup vs C Perl.
