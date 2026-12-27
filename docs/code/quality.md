# Code quality — ISO/IEC 25010 characteristics, metrics, and static invariants

`perlrs` measures code and product quality against ISO/IEC 25010:2023 (SQuaRE) and
enforces every structural invariant mechanically across compiler warnings, workspace crate
boundaries, cross-target compilation, differential parity, memory reclamation, and formal
verification (`PT-01`, `PT-02`).

Identifiers this document cites are registered in [`register.md`](../spec/register.md).

---

## 1 ISO/IEC 25010:2023 quality model

| Characteristic | Primary control in `perlrs` | Verification anchor |
|---|---|---|
| Functional suitability | Classic Perl 5.34 semantics, `501/517` active official `t/` pass, `1587/1587` `re/re_tests` (`PT-02`) | `bash scripts/parity.sh --gate`; `tests/differential.rs` |
| Performance efficiency | `>= 2.0x` speedup (`3.068x` geomean) and strictly lighter RSS across Core 50 (`PT-02`) | `bash benchmarks/bench.sh --assert-2x` |
| Compatibility | Exact differential stdout/exit parity vs `/usr/bin/perl v5.34.1` and 23 OS/arch targets (`PT-01`) | `tests/differential.rs`; `bash scripts/check-targets.sh` |
| Interaction capability | Standard Perl 5 CLI switches (`-e -n -p -a -l -F -M -T -V`) plus `--hardened`, `--gc-stats`, `--disasm`, and WCAG 2.2 web workbench | `src/cli.rs` unit tests; `bash scripts/verify-iso.sh` |
| Reliability | Zero crashes or timeouts across `517` official `t/` files, `517` adversarial tests, and `25/25` boundary cliffs; zero-leak cycle GC (`GC-02`) | `tests/memory_leaks.rs`; `benchmarks/boundaries/run.sh` |
| Security | `#![forbid(unsafe_code)]` on 9 safe crates/modules (`SE-01`), `SysOps` mediation (`SE-02`), ReDoS/depth bounds (`RE-01`–`RE-02`), formal proofs (`SE-07`) | `tests/security.rs`; `tests/security_parity.rs`; `scripts/verify-formal.sh` |
| Maintainability | 8-crate Rust workspace, `-D warnings` zero-warning policy, MSRV `1.82`, monohierarchy docs (`VM-05`) | `RUSTFLAGS="-D warnings" cargo test --workspace`; `node scripts/check-docs.mjs` |
| Flexibility | Native macOS/Linux/BSD/Solaris/Windows, static `musl`, 32-bit, big-endian, WASI, and zero-dep browser WASM (`PT-01`) | `bash scripts/check-targets.sh`; `bash scripts/verify-wasm.sh` |
| Safety | Isolated WASM Web Worker with `ALLOC_TABLE` validation and 5-second kill/respawn (`SE-06`); hardened `[profile.hardened]` unwind builds (`SE-04`) | `cargo test --lib wasm`; `cargo build --profile hardened` |

---

## 2 Workspace modularity and TCB separation

`perlrs` splits its ~234k LOC pure-Rust implementation into an 8-crate Cargo workspace so
unsafe boundaries, OS syscalls, compilation, regex matching, and hot VM dispatch stay
explicitly partitioned (`SE-01`):

| Crate | Role | `unsafe` policy | Primary sources |
|---|---|---|---|
| `perlrs-frontend` | Lexer, parser, AST | `#![forbid(unsafe_code)]` | `src/ast.rs`, `src/lexer.rs`, `src/parser.rs` |
| `perlrs-sys` | Platform OS layer, `SysOps` capability trait, `perlfunc_ext` FFI | Audited FFI only | `crates/perlrs-sys/src/sysops.rs`, `src/platform.rs`, `src/perlfunc_ext.rs` |
| `perlrs-regex-vm` | Three-tier regex engine, mini-VM, Unicode 13 tables | `#![forbid(unsafe_code)]` | `src/regex_engine.rs`, `src/regex_vm.rs`, `crates/perlrs-regex-vm/src/unidata.rs` |
| `perlrs-core` | Sealed `Value(u64)`, `Heap` slot arena, cycle GC, bytecode, interner, opt-in `jit` | Scoped TCB (`value`/`gc`/`jit`) | `src/value.rs`, `src/gc.rs`, `src/bytecode.rs`, `src/intern.rs`, `src/jit.rs` |
| `perlrs-compiler` | AST to register bytecode compiler | `#![forbid(unsafe_code)]` | `src/compiler.rs` |
| `perlrs-vm` | VM cold paths, builtins, Perl stdlib, `threads::shared` | `vm.rs <= 25` `unsafe {`; `stdlib.rs` `#![forbid(unsafe_code)]` | `src/vm.rs`, `src/builtins.rs`, `src/stdlib.rs` |
| `perlrs-vm-hot` | Hot register bytecode dispatch loop and inline caches | `vm_hot.rs <= 30` `unsafe {`; zero ambient OS calls | `src/vm_hot.rs` |
| `perlrs` (root) | CLI entrypoint, library API (`RunConfig`), WASM C-ABI (`cdylib`) | `main.rs`/`cli.rs` `#![forbid(unsafe_code)]`; Miri-verified `wasm.rs` | `src/lib.rs`, `src/main.rs`, `src/cli.rs`, `src/wasm.rs` |

---

## 3 Compiler hygiene and portability gates (`PT-01`)

`PT-01` Every crate in the workspace declares `rust-version = "1.82"` (`edition = "2021"`)
and compiles with zero warnings under `RUSTFLAGS="-D warnings"` across all 23 targets
verified by [`scripts/check-targets.sh`](../../scripts/check-targets.sh):

- **Zero external C library dependencies:** `crypt(3)`, binary DBM storage, regular
  expressions, Unicode 13 tables, and POSIX timezone handling are pure Rust.
- **No mandatory 64-bit hardware atomics:** Global counters use `PortableAtomicU64` and
  async-signal-safe `[AtomicU32; 2]` pending signal bitsets so 32-bit PowerPC and ARMv6
  targets build and run without 64-bit atomic instructions.
- **Graceful syscall degradation:** Missing platform syscalls return standard catchable
  `ENOSYS` (`$!`) rather than failing compilation or aborting.

---

## 4 Parity, memory, and performance preservation (`PT-02`)

`PT-02` No change may regress Classic Perl 5 semantic parity, introduce memory leaks, or
violate paired benchmark floors:

- **Cargo workspace suite (`268` tests):** `tests/differential.rs` (`88`),
  `tests/security_parity.rs` (`17`), `tests/security.rs` (`14`), `tests/unit_core.rs`
  (`9`), `tests/memory_leaks.rs` (`8`), `tests/portability.rs` (`8`), plus `124` crate unit
  tests — all `0` failed, `0` ignored.
- **Opt-in JIT parity:** Every bytecode or JIT change must pass both default VM tests and
  `cargo test --features jit -p perlrs-core --lib -- jit` plus `PERLRS_NO_JIT=1` parity.
- **Zero-leak verification:** `tests/memory_leaks.rs` asserts flat live-slot counts across
  cyclic hash graphs, self-referencing closures, blessed cycles, and lexical pad churn.
- **Core 50 benchmark floor:** `benchmarks/bench.sh --assert-2x` enforces `>= 2.0x` median
  speedup and strictly lower peak RSS than `/usr/bin/perl v5.34.1` with exact stdout parity.

---

## See also

[`standards.md`](standards.md) for authoring invariants and `SE-01`,
[`iso-compliance.md`](iso-compliance.md) for ISO/IEC 25010 baseline gating (`PT-03`),
[`../architecture/overview.md`](../architecture/overview.md) for system viewpoints, and
[`../portability.md`](../portability.md) for the 23-target support matrix.
