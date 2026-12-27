# Conformance — the permanent clause register

An implementation of `perlrs` conforms when it upholds every `VM`, `GC`, `RE`, `SE`, `PT`,
and `FM` clause registered here.

**A requirement not numbered here is not a normative contract.** Clause identifiers are
permanent: withdrawn clauses are marked withdrawn and never reused. Totals are omitted
intentionally; `node scripts/check-docs.mjs` recomputes them on every run (`FM-06`).

```text
VM-nn   virtual machine & architecture   enforced by perlrs-core, perlrs-compiler, perlrs-vm, perlrs-vm-hot
GC-nn   memory & cycle collection        enforced by src/gc.rs and tests/memory_leaks.rs
RE-nn   regex engine & ReDoS bounds      enforced by perlrs-regex-vm and tests/security_parity.rs
SE-nn   security & TCB isolation         enforced by perlrs-sys, src/vm.rs, src/wasm.rs, proofs/, tests/security*.rs
PT-nn   portability & quality gates      enforced by scripts/check-targets.sh, scripts/parity.sh, scripts/verify-iso.sh
FM-nn   corpus form & vocabulary law     enforced by scripts/check-docs.mjs
```

---

## 1 Virtual machine and architecture clauses (`VM`)

| Clause | Owning document | Statement |
|---|---|---|
| `VM-01` | [`../architecture/memory-and-runtime.md`](../architecture/memory-and-runtime.md) | Every scalar register holds a sealed 64-bit NaN-boxed `Value(u64)` packing i48, f64, undef, FALSE, inline `<= 6 B` strings, and `GcId` |
| `VM-02` | [`../architecture/memory-and-runtime.md`](../architecture/memory-and-runtime.md) | Bytecode instructions stay `Op <= 16 B` with fallible `BuiltinId::from_u16` dispatch and zero `std::mem::transmute` |
| `VM-03` | [`../architecture/memory-and-runtime.md`](../architecture/memory-and-runtime.md) | Opt-in macOS ARM64 loop JIT (`jit` feature, excluded from default builds) preserves VM parity, enforces `JitWriteGuard` W^X and `MAX_JIT_PAGES`, and passes Z3 SMT validation |
| `VM-04` | [`../architecture/overview.md`](../architecture/overview.md) | Mach-O PGO orderfile (`scripts/macos.order`) keeps `__text_boot <= 16,384 B` and `__text_hot <= 196,608 B` on macOS ARM64 release builds |
| `VM-05` | [`../architecture/overview.md`](../architecture/overview.md) | One fact, one home: architecture, governance, and ISO baselines live once in their owning documents without duplication |
| `VM-06` | [`../architecture/decisions.md`](../architecture/decisions.md) | Architectural decisions (`ADR-01`–`ADR-08`) record rationale, rejected alternatives, and numeric reversal triggers per ISO/IEC/IEEE 42010:2022 |

---

## 2 Memory and cycle collection clauses (`GC`)

| Clause | Owning document | Statement |
|---|---|---|
| `GC-01` | [`../architecture/memory-and-runtime.md`](../architecture/memory-and-runtime.md) | Managed objects live in a contiguous arena (`16 B` `ObjHeader`, `48 B` `Option<Slot>`) with immediate LIFO `DESTROY` on scope exit for non-cyclic values |
| `GC-02` | [`../architecture/memory-and-runtime.md`](../architecture/memory-and-runtime.md) | Bacon-Rajan trial deletion paired with an `O(n)` closed-component collector reclaims cyclic hashes, arrays, blessed objects, and self-referencing closures with bounded live slots |
| `GC-03` | [`../architecture/memory-and-runtime.md`](../architecture/memory-and-runtime.md) | Generational weak references pair slot indices with monotonic generation counters to prevent use-after-free and ABA aliasing after slot reuse |
| `GC-04` | [`../architecture/memory-and-runtime.md`](../architecture/memory-and-runtime.md) | 4-tier hash tables (`PerlHash::Small`, `SmallKeys`, `MedKeys`, `Map`) use seeded hashing with zero unseeded `FxHash` or `rustc-hash` dependencies |

---

## 3 Regex engine clauses (`RE`)

| Clause | Owning document | Statement |
|---|---|---|
| `RE-01` | [`../architecture/security-and-sandbox.md`](../architecture/security-and-sandbox.md) | Patterns without backreferences or lookarounds run via SIMD literal matchers or linear-time NFA/DFA matching for ReDoS immunity |
| `RE-02` | [`../architecture/security-and-sandbox.md`](../architecture/security-and-sandbox.md) | Backtracking fallback enforces cumulative `MatchContext` step budgets and explicit parenthesis nesting depth caps (`<= 200` / `<= 128` mini-VM) |
| `RE-03` | [`../architecture/security-and-sandbox.md`](../architecture/security-and-sandbox.md) | Untrusted dynamic regex patterns cannot execute `(?{...})` or `(??{...})` code blocks without explicit per-VM compile-time `use re 'eval'` trust |

---

## 4 Security and TCB clauses (`SE`)

| Clause | Owning document | Statement |
|---|---|---|
| `SE-01` | [`../code/standards.md`](../code/standards.md) | All 9 safe crates and modules enforce `#![forbid(unsafe_code)]`; `src/vm.rs` (`<= 25`) and `src/vm_hot.rs` (`<= 30`) stay within strict `unsafe` budgets |
| `SE-02` | [`../architecture/security-and-sandbox.md`](../architecture/security-and-sandbox.md) | All OS, FS, network, DNS, process, IPC, DBM, env, signal, stdio (`SysOpsIoHost`), and exit sinks route through the capability `SysOps` trait |
| `SE-03` | [`../architecture/security-and-sandbox.md`](../architecture/security-and-sandbox.md) | Independent `Vm` instances share zero mutable thread-local or process-global state across `re 'eval'` trust, `%ENV`, charnames, `pack` pointers, and `threads::shared` |
| `SE-04` | [`../architecture/security-and-sandbox.md`](../architecture/security-and-sandbox.md) | Hardened profiles (`RunConfig::hardened()`, `--hardened`/`--sandboxed`/`--restricted`, `[profile.hardened]`) enforce step, heap, recursion, output, and allocation caps plus `-T` taint and CVE-2016-1238 `@INC` parity |
| `SE-05` | [`../architecture/security-and-sandbox.md`](../architecture/security-and-sandbox.md) | Tempfiles and `-i` edits use atomic `0600` CSPRNG creation (CWE-377); `fcntl`, `ioctl`, and SysV IPC enforce allowlists and buffer-length bounds |
| `SE-06` | [`../architecture/security-and-sandbox.md`](../architecture/security-and-sandbox.md) | Browser WASM runs in a Web Worker with `ALLOC_TABLE` pointer validation, `wasm_seed_hash`, a 5-second timeout, and zero `innerHTML`/`eval` sinks |
| `SE-07` | [`../architecture/security-and-sandbox.md`](../architecture/security-and-sandbox.md) | Core TCB invariants are verified by nightly Miri, Kani harnesses, Z3 SMT (`jit_arm64_tv.py`), Verus specs, and libFuzzer differential fuzzing |

---

## 5 Portability and quality clauses (`PT`)

| Clause | Owning document | Statement |
|---|---|---|
| `PT-01` | [`../code/quality.md`](../code/quality.md) | All 8 workspace crates build warning-free (`RUSTFLAGS="-D warnings"`, MSRV `1.82`) across all 23 targets (`scripts/check-targets.sh`) with zero external C library dependencies |
| `PT-02` | [`../code/quality.md`](../code/quality.md) | Changes preserve differential parity against `/usr/bin/perl v5.34.1`, zero leaks, and paired benchmark floors (`>= 2.0x` speedup and lighter RSS on Core 50) |
| `PT-03` | [`../code/iso-compliance.md`](../code/iso-compliance.md) | All 11 adopted ISO standards maintain committed `docs/iso/*.json` baselines verified monotonically with `--prev` via `scripts/verify-iso.sh` and zero prompt-text leakage |

---

## 6 Form clauses (`FM`)

| Clause | Owning document | Statement |
|---|---|---|
| `FM-02` | [`../code/form.md`](../code/form.md) | Every law document under `docs/spec/`, `docs/code/`, and `docs/architecture/` uses the title form `# Subject — gloss` |
| `FM-03` | [`../code/form.md`](../code/form.md) | Numbered `## 1`, `## 2`, ... sections are consecutive; only opener and `## See also` are unnumbered |
| `FM-04` | [`../code/form.md`](../code/form.md) | Every relative Markdown link across root docs and `docs/` resolves to an existing repository path |
| `FM-05` | [`../code/form.md`](../code/form.md) | Every cited clause is registered here, and every registered clause is unique and cited in its owning document |
| `FM-06` | [`../code/form.md`](../code/form.md) | No stored clause totals in prose; `scripts/check-docs.mjs` recomputes totals on every run |
| `FM-08` | [`../code/form.md`](../code/form.md) | Prose lines in law documents wrap at 95 columns (tables, code blocks, headings, unbreakable tokens exempt) |
| `FM-09` | [`../code/form.md`](../code/form.md) | Character hygiene: no curly quotes, tabs, trailing whitespace, CRLF, or consecutive blank lines |
| `FM-10` | [`../code/form.md`](../code/form.md) | One spelling per concept; code identifiers match source spelling in backticks |
| `FM-22` | [`../code/standards.md`](../code/standards.md) | Exported CLI flags, Rust crates, JSON keys, and test naming follow `docs/code/standards.md` |
| `FM-24` | [`glossary.md`](glossary.md) | Forbidden retired tokens appear only as mentions in `docs/spec/glossary.md` §3 and dated `CHANGELOG.md` entries |

---

## See also

[`conformance.md`](conformance.md) for the claim-to-check matrix,
[`glossary.md`](glossary.md) for controlled terminology, and
[`../code/form.md`](../code/form.md) for corpus form rules.
