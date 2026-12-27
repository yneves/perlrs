# Glossary — ISO 704 controlled terms and retired vocabulary

This glossary defines the canonical technical vocabulary of `perlrs` under ISO 704:2022
(genus plus delimiting characteristic, monosemic naming, and acyclic concept hierarchy) and
records retired terms prohibited outside §3 and dated release history (`FM-24`). Its
machine-verified counterpart is [`docs/iso/glossary.json`](../iso/glossary.json).

Identifiers this document cites are registered in [`register.md`](register.md).

---

## 1 Runtime and memory terms

- **perlrs Runtime:** A language execution system that implements Classic Perl 5 semantics
  in pure Rust without linking `libperl` (`src/lib.rs`).
- **NaN-boxed Value:** A 64-bit tagged scalar representation (`Value(u64)`) that encodes
  signed 48-bit integers, IEEE-754 floats, `undef`, `FALSE`, inline strings up to 6 bytes,
  and heap handles inside quiet-NaN bit patterns (`src/value.rs`, `VM-01`).
- **Slot Arena:** A contiguous heap storage table that stores managed runtime objects in
  48-byte `Option<Slot>` entries with 16-byte `ObjHeader` metadata (`src/gc.rs`, `GC-01`).
- **Cycle Collector:** An automatic memory reclamation subsystem that pairs deterministic
  reference counting with Bacon-Rajan trial deletion and closed-component collection
  (`src/gc.rs`, `GC-02`).
- **Closed-Component Fast Collector:** A linear-time cycle reclamation pass that reclaims
  isolated reference cycles in `O(n)` steps without relying on fixed trial-deletion root
  caps (`src/gc.rs`, `GC-02`).
- **Generational Weak Reference:** A non-owning object handle that pairs an arena index
  with a monotonic generation counter to prevent use-after-free and ABA aliasing after slot
  reuse (`src/gc.rs`, `GC-03`).
- **Register Bytecode VM:** A virtual machine interpreter that dispatches fixed-width
  instructions (`Op <= 16` bytes) across virtual register frames (`src/vm.rs`, `VM-02`).
- **Monomorphic Inline Cache:** A call-site dispatch cache that records the most recently
  observed target class and method handle to skip hash lookups on repeated dispatch
  (`src/vm_hot.rs`).
- **ARM64 Loop JIT:** An opt-in native machine-code compiler (`jit` feature) that emits
  AArch64 instructions for numeric loops on macOS ARM64 while falling back to the portable
  VM elsewhere (`src/jit.rs`, `VM-03`).

---

## 2 Security, regex, delivery, and verification terms

- **Capability SysOps Boundary:** A pluggable Rust trait (`SysOps`) and I/O adapter
  (`SysOpsIoHost`) mediating all filesystem, network, process, IPC, environment, signal,
  stdio, and exit effects across `HostSysOps`, `RestrictedSysOps`, and `DenyAllSysOps`
  (`crates/perlrs-sys/src/sysops.rs`, `SE-02`).
- **Three-Tier Regex Engine:** A pattern matching subsystem that routes patterns through
  SIMD literal/fast-path matchers, a bounded linear-time NFA/DFA engine, or a backtracking
  fallback for backreferences and lookarounds (`src/regex_engine.rs`, `RE-01`–`RE-03`).
- **Linear-Time ReDoS Immunity:** A worst-case runtime safety property that bounds matching
  work linearly with input length on patterns free of backreferences and arbitrary code
  execution (`src/regex_engine.rs`, `RE-01`).
- **PGO Mach-O Orderfile:** A linker symbol ordering specification that groups hot
  instruction pages into bounded `__text_boot` and `__text_hot` bands from profile-guided
  runs (`scripts/macos.order`, `VM-04`).
- **WASM Sandbox Worker:** An isolated browser execution host that runs `perlrs.wasm`
  inside a Web Worker with in-memory `STDIN`/`STDOUT`/`STDERR`, `ALLOC_TABLE` pointer
  validation, a 5-second timeout, and instant termination/respawn (`web/worker.js`,
  `SE-06`).
- **Differential Parity Oracle:** An automated verification harness that executes identical
  Perl 5 programs against both `perlrs` and system `/usr/bin/perl v5.34.1` and asserts
  matching stdout and exit codes (`scripts/parity.sh`, `PT-02`).
- **Legitimate Skip-All:** A baseline-verified test exclusion that occurs only when the
  reference `/usr/bin/perl v5.34.1` binary itself emits `1..0 # Skip` for the same platform
  or build reason (`scripts/parity.sh`).
- **Boundary Cliff Workload:** An escalating resource-stress benchmark that increases
  input, cycle, or pattern complexity under 8-second and 1 GB RSS limits until classic
  Perl 5 fails by timeout or OOM (`benchmarks/boundaries/run.sh`).

---

## 3 Retired and forbidden vocabulary (`FM-24`)

`FM-24` The retired tokens below are forbidden outside this section and dated entries in
[`CHANGELOG.md`](../../CHANGELOG.md). `node scripts/check-docs.mjs` fails if any appears
in active documentation, source code, or tests:

| Forbidden token | Canonical replacement | Reason |
|---|---|---|
| `hairy` | `adversarial` or `complex` | Informal prompt phrasing retired during lexicon sweep |
| `superlative one-liner labels` | `verified one-liners` | Promotional prompt phrasing banned by `scripts/check-docs.mjs` and `polish` |
| `rust-to-perl` | `perlrs` | Pre-rename slug replaced by canonical package name |
| `scripts/verify-wasm.mjs` | `scripts/verify-wasm.sh` | Retired Node verifier replaced by pure-Rust `wasmi` runner |

---

## See also

[`register.md`](register.md) for permanent clause identifiers,
[`../iso/glossary.json`](../iso/glossary.json) for the ISO 704 JSON registry, and
[`../code/form.md`](../code/form.md) for corpus verification rules.
