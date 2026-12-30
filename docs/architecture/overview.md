# Architecture — ISO 42010 viewpoints, crate topology, and execution pipeline

This document describes the architecture of `perlrs` under ISO/IEC/IEEE 42010:2022. Every
normative architectural fact lives once in its owning file (`VM-05`); detailed runtime
internals, security boundaries, and architecture decision records live in their companion
chapters under `docs/architecture/`.

Identifiers this document cites are registered in [`register.md`](../spec/register.md).

---

## 1 Stakeholders and architectural concerns

`perlrs` serves four primary stakeholder groups with five explicit system concerns
(mirrored in [`docs/iso/architecture.json`](../iso/architecture.json)):

| Stakeholder group | Primary concerns |
|---|---|
| CLI operators running Classic Perl 5 scripts and one-liners | Semantic parity including LIFO `DESTROY`, startup latency, predictable CLI switches |
| Runtime engineers optimizing VM throughput, RSS, and layout | Instruction-cache locality (`VM-04`), bounded memory (`GC-01`–`GC-02`), portable JIT parity (`VM-03`) |
| Security reviewers auditing untrusted input and WASM isolation | Minimized TCB (`SE-01`), capability `SysOps` (`SE-02`), ReDoS/depth caps (`RE-01`–`RE-02`), WASM ABI (`SE-06`) |
| Maintainers and researchers verifying parity and benchmarks | Reproducible differential oracles (`PT-02`), 23-target portability (`PT-01`), ISO governance (`PT-03`) |

---

## 2 Architectural viewpoints

The system description separates into four complementary viewpoints:

1. **Data representation viewpoint:** Sealed 64-bit NaN-boxed `Value(u64)`, `48 B`
   `Option<Slot>`, `16 B` `ObjHeader`, and tiered seeded hash tables (`VM-01`, `GC-01`,
   `GC-04`). Covered in [`memory-and-runtime.md`](memory-and-runtime.md).
2. **Execution pipeline viewpoint:** Lexer, parser, register bytecode compiler, cold/hot VM
   dispatch, monomorphic inline caches, and opt-in macOS ARM64 loop JIT (`VM-02`, `VM-03`).
   Covered in §3–§4 below and [`memory-and-runtime.md`](memory-and-runtime.md).
3. **Memory, regex, and security viewpoint:** Immediate RC + Bacon-Rajan + `O(n)`
   closed-component cycle GC, three-tier linear-time regex engine, capability `SysOps`, and
   formal proof harnesses (`GC-02`, `RE-01`–`RE-03`, `SE-01`–`SE-07`). Covered in
   [`security-and-sandbox.md`](security-and-sandbox.md).
4. **Portability and delivery viewpoint:** 23-target pure-Rust cross-compilation with zero
   external C libraries, Mach-O PGO orderfile layout (`VM-04`), and zero-dependency
   `wasm32-unknown-unknown` browser Web Worker delivery (`SE-06`, `PT-01`). Covered in §5
   below and [`../portability.md`](../portability.md).

---

## 3 Workspace crate topology (DAG)

`perlrs` compiles as an acyclic 8-crate Cargo workspace (`Cargo.toml`) so safe parsing,
compilation, regex matching, and hot VM dispatch stay statically isolated from OS FFI
(`SE-01`). In particular, `perlrs-vm-hot` has zero direct dependency on `perlrs-sys`:

```text
  perlrs (root: CLI, RunConfig, WASM cdylib)
   ├── perlrs-vm-hot  ──> perlrs-vm, perlrs-compiler, perlrs-core, perlrs-frontend
   ├── perlrs-vm      ──> perlrs-compiler, perlrs-core, perlrs-frontend, perlrs-sys
   ├── perlrs-compiler──> perlrs-core, perlrs-frontend                   (#![forbid(unsafe_code)])
   ├── perlrs-core    ──> perlrs-regex-vm, perlrs-frontend, perlrs-sys   (Value, GC, opt-in jit)
   ├── perlrs-regex-vm──> perlrs-frontend                                (#![forbid(unsafe_code)])
   ├── perlrs-frontend──> (leaf crate)                                   (#![forbid(unsafe_code)])
   └── perlrs-sys     ──> (leaf crate: SysOps trait, platform, FFI)
```

| Crate | Direct workspace dependencies (`Cargo.toml`) | TCB / `unsafe` boundary |
|---|---|---|
| `perlrs-frontend` | *(none)* | `#![forbid(unsafe_code)]` |
| `perlrs-sys` | *(none)* | Audited OS/FFI and `SysOps` capability trait |
| `perlrs-regex-vm` | `perlrs-frontend` | `#![forbid(unsafe_code)]` |
| `perlrs-core` | `perlrs-frontend`, `perlrs-sys`, `perlrs-regex-vm` | Sealed `Value`, `Heap`/GC, opt-in `jit` |
| `perlrs-compiler` | `perlrs-frontend`, `perlrs-core` | `#![forbid(unsafe_code)]` |
| `perlrs-vm` | `perlrs-frontend`, `perlrs-sys`, `perlrs-core`, `perlrs-compiler` | `vm.rs <= 25` `unsafe {`; `stdlib.rs` `#![forbid(unsafe_code)]` |
| `perlrs-vm-hot` | `perlrs-core`, `perlrs-vm`, `perlrs-frontend`, `perlrs-compiler` | `vm_hot.rs <= 30` `unsafe {`; zero `perlrs-sys` dep |
| `perlrs` (root) | `perlrs-frontend`, `perlrs-sys`, `perlrs-core`, `perlrs-compiler`, `perlrs-vm`, `perlrs-vm-hot` | `main.rs`/`cli.rs` `#![forbid(unsafe_code)]`; Miri `wasm.rs` |

Every crate boundary is mechanically verified by `cargo test --workspace`, `audit.mjs map`
(`0` dependency cycles), and `git fly map-check .fly/repo.map.fbw --repo . --strict`.

---

## 4 End-to-end execution pipeline

1. **Source ingestion (`src/cli.rs`, `src/lib.rs`):** Parses Classic Perl 5 switches
   (`-e`, `-n`, `-p`, `-a`, `-l`, `-F`, `-M`, `-T`, `-I`, `-0777`, `-V`) and hardening
   flags (`--hardened`, `--sandboxed`, `--restricted`, `--max-steps`, `--max-heap`) into a
   `RunConfig` carrying an explicit `Arc<dyn SysOps>` policy and `ResourceBudget`.
2. **Lexing and parsing (`perlrs-frontend`):** Context-sensitive Perl 5 lexer
   (`src/lexer.rs`) and recursive-descent parser (`src/parser.rs`) enforce explicit nesting
   depth caps and read source files through `SysOps` rather than direct `std::fs` calls.
3. **Register bytecode compilation (`perlrs-compiler`):** Lowers the AST into compact
   register instructions (`Op <= 16 B`, `VM-02`) with `BEGIN`/`UNITCHECK`/`CHECK`/`INIT`/
   `END` phase handling, fused loop instructions (`ForIntStep`), and lexical pad slots.
4. **Execution (`perlrs-vm-hot`, `perlrs-vm`):** Executes the hot register loop with
   monomorphic inline caches, outlined cold limit checks (`check_limits_cold`), and
   `SysOps`-mediated builtins and stdlib. On macOS ARM64 when built with `--features jit`,
   eligible numeric loops may dispatch to the optional native loop JIT (`VM-03`).
5. **Deterministic teardown (`perlrs-core`):** Drops scopes with immediate LIFO `DESTROY`
   calls (`GC-01`) and reclaims reference cycles through Bacon-Rajan trial deletion and the
   `O(n)` closed-component collector (`GC-02`).

---

## 5 Binary layout, orderfile, and correspondence rules (`VM-04`, `VM-05`)

- `VM-04` On macOS ARM64 release builds, [`build.rs`](../../build.rs) passes the 7-band
  profile-guided Mach-O orderfile [`scripts/macos.order`](../../scripts/macos.order) to the
  linker (guarded strictly to `CARGO_CFG_TARGET_OS=macos` and
  `CARGO_CFG_TARGET_ARCH=aarch64`), keeping `__text_boot <= 16,384 B` and
  `__text_hot <= 196,608 B` for instruction-cache locality.
- `VM-05` Correspondence rules keep architecture prose, JSON baselines, and executables
  synchronized:
  - Every ADR in [`decisions.md`](decisions.md) cites its primary source file and matches
    [`docs/iso/architecture.json`](../iso/architecture.json).
  - Every benchmark and layout figure published in `web/` derives from
    [`scripts/export-web-benchmarks.py`](../../scripts/export-web-benchmarks.py).
  - Every WebAssembly one-liner in `web/data/oneliners.json` is executed and verified by
    [`scripts/verify-wasm.sh`](../../scripts/verify-wasm.sh).

---

## See also

[`memory-and-runtime.md`](memory-and-runtime.md) for data representation and GC internals,
[`security-and-sandbox.md`](security-and-sandbox.md) for `SysOps` and formal proofs,
[`decisions.md`](decisions.md) for `ADR-01`–`ADR-08`, and
[`../code/quality.md`](../code/quality.md) for ISO/IEC 25010 quality metrics.
