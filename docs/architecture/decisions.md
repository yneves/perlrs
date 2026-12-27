# Architecture decisions — ADR-01 through ADR-08 with reversal triggers

This ledger records the primary architectural decisions of `perlrs` per ISO/IEC/IEEE
42010:2022 (`VM-06`). Each record states the decision, rationale, rejected alternatives,
primary owning source file, and objective reversal trigger, synchronized with
[`docs/iso/architecture.json`](../iso/architecture.json).

Identifiers this document cites are registered in [`register.md`](../spec/register.md).

---

## 1 `ADR-01` — 64-bit NaN-boxed `Value` and 48-byte arena slots

- **Owning source:** `src/value.rs`, `src/gc.rs` (`VM-01`, `GC-01`).
- **Decision:** Represent scalars in a sealed 64-bit NaN-boxed `Value(u64)` (i48, f64,
  `undef`, `FALSE`, inline `<= 6 B` strings, `GcId`) backed by `48 B` `Option<Slot>` arena
  entries with `16 B` `ObjHeader` metadata.
- **Rationale:** Eliminates heap allocation for numbers, booleans, `undef`, and short
  strings while keeping arena RSS strictly lighter than Classic Perl 5's SV allocation
  model.
- **Rejected alternatives:** Tagged Rust enum (`16–24 B` per scalar); pointer-per-SV heap
  allocation.
- **Reversal trigger:** Requirement for unboxed `> 48`-bit inline integers or target
  platforms with non-canonical 64-bit pointer/bit representations incompatible with IEEE-754
  quiet-NaN tagging.

---

## 2 `ADR-02` — Immediate RC plus Bacon-Rajan and `O(n)` closed-component GC

- **Owning source:** `src/gc.rs` (`GC-01`, `GC-02`, `GC-03`).
- **Decision:** Combine immediate reference counting with a Bacon-Rajan trial-deletion
  cycle collector, an uncapped `O(n)` closed-component fast collector, and generational
  weak references.
- **Rationale:** Preserves Classic Perl 5 deterministic LIFO `DESTROY` execution on scope
  exit while eliminating chronic cyclic memory leaks in bounded RSS.
- **Rejected alternatives:** Pure reference counting (leaks reference cycles and closures);
  stop-the-world tracing GC (breaks deterministic `DESTROY`).
- **Reversal trigger:** Sustained cycle collection pause latency exceeding `5 ms` on cyclic
  workloads under `1M` live objects.

---

## 3 `ADR-03` — Three-tier regex engine with linear-time primary path

- **Owning source:** `src/regex_engine.rs`, `src/regex_vm.rs` (`RE-01`–`RE-03`).
- **Decision:** Route patterns through SIMD literal matchers (Tier 1), a linear-time
  NFA/DFA `regex` engine (Tier 2), and a budget-capped, depth-capped backtracking VM
  (Tier 3) for backreferences, lookarounds, and trusted code eval.
- **Rationale:** Combines linear-time ReDoS immunity and SIMD throughput on standard
  patterns with full Classic Perl 5 regex compatibility (`1587/1587` `re/re_tests`).
- **Rejected alternatives:** Pure backtracking engine (exponential ReDoS); pure DFA engine
  (cannot support backreferences or lookarounds).
- **Reversal trigger:** Discovery of an unmitigated exponential backtracking path on a
  pattern accepted by Tier 1 or Tier 2.

---

## 4 `ADR-04` — Opt-in macOS ARM64 loop JIT with portable VM baseline

- **Owning source:** `src/jit.rs`, `Cargo.toml` (`VM-03`).
- **Decision:** Gate the native AArch64 loop JIT behind the opt-in `jit` Cargo feature
  (excluded from `default = []`), backed by `JitWriteGuard` W^X, `MAX_JIT_PAGES`, Z3 SMT
  translation validation, and `PERLRS_NO_JIT=1` portable VM equivalence.
- **Rationale:** Keeps default release and hardened binaries free of RWX/JIT attack surface
  while allowing opt-in maximum numeric loop throughput on Apple Silicon.
- **Rejected alternatives:** Heavy third-party JIT dependency (bloats binary size and
  compile time); unconditional always-on JIT (expands attack surface and breaks W^X / WASM
  hosts).
- **Reversal trigger:** JIT parity divergence against `PERLRS_NO_JIT=1` or an unproved
  ARM64 encoder soundness defect.

---

## 5 `ADR-05` — 7-band profile-guided Mach-O orderfile (`scripts/macos.order`)

- **Owning source:** `scripts/macos.order`, `build.rs` (`VM-04`).
- **Decision:** Pack hot startup and interpreter dispatch symbols into bounded
  `__text_boot` (`<= 16,384 B`) and `__text_hot` (`<= 196,608 B`) sections on macOS ARM64
  using a 7-band PGO orderfile guarded strictly to `macos` + `aarch64`.
- **Rationale:** Minimizes instruction-cache misses and startup page faults without
  affecting non-macOS cross-compilation targets.
- **Rejected alternatives:** Default linker object order; manual symbol pinning of cold
  regex compiler routines.
- **Reversal trigger:** `__text_hot` exceeds `196,608 B` or `__text_boot` exceeds
  `16,384 B`.

---

## 6 `ADR-06` — Zero-dependency C-ABI WebAssembly module in Web Worker

- **Owning source:** `src/wasm.rs`, `web/worker.js` (`SE-06`).
- **Decision:** Compile `perlrs` directly to `wasm32-unknown-unknown` with a minimal C-ABI
  (`ALLOC_TABLE` validated, `DenyAllSysOps`) executed inside a browser Web Worker with a
  5-second kill/respawn timeout.
- **Rationale:** Eliminates JS runtime/bundler bloat, keeps the UI main thread responsive
  on infinite loops, and enforces memory safety under Miri.
- **Rejected alternatives:** Main-thread WASM execution (freezes browser tab); remote
  server-side Perl execution sandbox.
- **Reversal trigger:** Browser requirement for persistent POSIX filesystem or raw socket
  emulation beyond in-memory streams.

---

## 7 `ADR-07` — Capability `SysOps` mediation and sealed TCB workspace split

- **Owning source:** `crates/perlrs-sys/src/sysops.rs`, `src/gc.rs`,
  `tests/security_parity.rs` (`SE-01`, `SE-02`, `SE-03`).
- **Decision:** Route every OS, FS, network, IPC, env, signal, stdio (`SysOpsIoHost`), and
  exit effect through `Arc<dyn SysOps>`, forbid `unsafe` in 9 safe crates/modules, cap
  `unsafe` blocks in `vm.rs` (`<= 25`) and `vm_hot.rs` (`<= 30`), and prohibit mutable
  cross-VM TLS/globals.
- **Rationale:** Enables safe embedding and default-deny sandboxing (`DenyAllSysOps`) while
  confining auditable `unsafe` code to a narrow, formally tested TCB.
- **Rejected alternatives:** Direct ambient `std::fs`/`std::process`/`libc` calls scattered
  through builtins; relying on external OS sandboxes alone for embedded Rust callers.
- **Reversal trigger:** Any ambient OS syscall or cross-VM global state leak bypassing
  `DenyAllSysOps` in `tests/security_parity.rs`.

---

## 8 `ADR-08` — Zero-external-C 23-target portability with MSRV 1.82

- **Owning source:** `src/platform.rs`, `src/perlfunc_ext.rs`, `scripts/check-targets.sh`,
  `docs/portability.md` (`PT-01`).
- **Decision:** Implement `crypt(3)`, binary DBM, regex, Unicode 13 tables, and portable
  64-bit atomics (`PortableAtomicU64`) in pure Rust targeting MSRV `1.82`, verified across
  23 OS/architecture/endianness targets including static `musl` Linux, 32-bit, big-endian,
  BSD, Solaris/illumos, Windows, and WASI.
- **Rationale:** Allows drop-in deployment on legacy Linux (`glibc`-free static `musl`)
  and diverse Unix servers without C library ABI breakage or mandatory 64-bit hardware
  atomics.
- **Rejected alternatives:** Dynamically linking host `libcrypt`/`libgdbm`/`libpcre`;
  restricting builds to 64-bit little-endian Linux and macOS.
- **Reversal trigger:** Any of the 23 targets in `scripts/check-targets.sh` failing under
  `RUSTFLAGS="-D warnings"` or requiring an external shared C library.

---

## See also

[`overview.md`](overview.md) for system viewpoints and crate topology,
[`../iso/architecture.json`](../iso/architecture.json) for the ISO 42010 JSON baseline, and
[`../spec/conformance.md`](../spec/conformance.md) for executable anchors.
