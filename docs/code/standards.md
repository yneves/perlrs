# Standards — authoring invariants, unsafe budgets, naming, and test gates

These rules bind while writing code, tests, and documentation for `perlrs`. A compiler
cannot catch a workaround that compiles, a guess that happens to pass, or a comment that
drifts from the architecture. Do not paste `docs/architecture/` or `docs/spec/` into code.

Identifiers this document cites are registered in [`register.md`](../spec/register.md).

---

## 1 Authoring invariants

- **No workarounds:** Do not limp past a defect in a layer we own. Reproduce it with a
  minimal Perl 5 test, fix it at the root cause, and delete any temporary shim.
- **No speculation:** Never guess Classic Perl 5 semantics or runtime layout. Compare
  against `/usr/bin/perl` (`v5.34.1`), inspect the source file, or run the command that
  proves the claim.
- **General optimizations only:** Prefer general compiler, VM, GC, and regex improvements
  over benchmark-specific pattern matching.
- **One fact, one home (`VM-05`):** [`AGENTS.md`](../../AGENTS.md) stays a thin pointer to
  `docs/architecture/`, `docs/spec/`, and `docs/code/`. Never copy law or ISO rubrics into
  comments, commit messages, or rules.
- **Enforce security in code and tests:** Never track unresolved vulnerabilities as open
  planning documents; fix the code and add a permanent regression test in
  `tests/security.rs` or `tests/security_parity.rs`.
- **Git safety:** Never rewrite history, force-push `main`, skip hooks (`--no-verify`), or
  stage unrelated files (`git add -A`) in a dirty working tree.
- **Zero prompt-text leakage:** Never copy raw user prompt wording, casual slang, or
  process jargon into UI copy, docs, comments, or identifiers (`FM-24`).

---

## 2 Trusted computing base and unsafe budgets (`SE-01`)

`SE-01` Every safe crate and module must enforce `#![forbid(unsafe_code)]`, and runtime
files that require `unsafe` for NaN-boxed dispatch or FFI must stay strictly within
mechanically verified budgets (`tests/security_parity.rs`):

| Surface | Constraint | Verification |
|---|---|---|
| `src/main.rs`, `src/cli.rs`, `src/bytecode.rs`, `src/intern.rs`, `src/regex_engine.rs`, `src/stdlib.rs` | `#![forbid(unsafe_code)]` | `structural_tcb_and_isolation_invariants_enforced_in_code` |
| `crates/perlrs-frontend`, `crates/perlrs-compiler`, `crates/perlrs-regex-vm` | `#![forbid(unsafe_code)]` | `structural_tcb_and_isolation_invariants_enforced_in_code` |
| `src/vm.rs` | `<= 25` `unsafe {` blocks; zero ambient `Command::new` / `os_*` / cross-VM TLS | `structural_tcb_and_isolation_invariants_enforced_in_code` |
| `src/vm_hot.rs` | `<= 30` `unsafe {` blocks; zero `std::fs` / `std::env` / `platform::os_*` | `structural_tcb_and_isolation_invariants_enforced_in_code` |
| `Cargo.toml` and all `crates/*/Cargo.toml` | Zero `rustc-hash` / `FxHash`; `jit` opt-in and excluded from `default` | `structural_tcb_and_isolation_invariants_enforced_in_code` |
| `src/value.rs` | Sealed `Value(u64)` inner field; `to_bits()` accessor only | `structural_tcb_and_isolation_invariants_enforced_in_code` |
| `src/jit.rs` | `JitWriteGuard`, `MAX_JIT_PAGES`, zero release-stripped `debug_assert!` | `structural_tcb_and_isolation_invariants_enforced_in_code` |

Every remaining `unsafe` block must carry an adjacent `// SAFETY:` comment stating the
exact invariant upheld by the caller.

---

## 3 Comments and suppressions

A comment records **why** code is shaped a particular way or cites the clause (`VM-01`,
`GC-02`, `SE-02`) or Perl 5 behavior that requires it — never a paraphrase of the next
statement (`VM-05`). Any `#[allow(...)]` attribute must be narrowly scoped to the smallest
item with a concise reason.

---

## 4 Identifier and interface shapes (`FM-22`)

`FM-22` Exported surfaces follow consistent casing conventions with one canonical name per
concept:

| Surface | Convention | Examples |
|---|---|---|
| Classic Perl CLI switches | Perl 5 compatible (`-e`, `-n`, `-p`, `-a`, `-l`, `-F`, `-M`, `-T`, `-I`, `-V`) | `perlrs -lane '...'`, `perlrs -T script.pl` |
| `perlrs` extension flags | `kebab-case` (`--flag`, `--key=val`) | `--hardened`, `--sandboxed`, `--restricted`, `--gc-stats`, `--disasm` |
| Rust workspace crates | `perlrs-<role>` (`kebab-case`) | `perlrs-core`, `perlrs-sys`, `perlrs-frontend`, `perlrs-compiler`, `perlrs-vm`, `perlrs-vm-hot`, `perlrs-regex-vm` |
| Rust public types and traits | `PascalCase` | `Value`, `GcId`, `RunConfig`, `SysOps`, `DenyAllSysOps`, `ResourceBudget` |
| WASM C-ABI exports | `wasm_<verb>` (`snake_case`) | `wasm_alloc`, `wasm_dealloc`, `wasm_run`, `wasm_result_copy`, `wasm_seed_hash` |
| ISO compliance registries | `<standard>.json` (`kebab-case`) | `docs/iso/architecture.json`, `docs/iso/software-quality.json` |
| Integration test suites | `<domain>.rs` (`snake_case`) | `tests/unit_core.rs`, `tests/memory_leaks.rs`, `tests/security_parity.rs`, `tests/portability.rs` |

Retired vocabulary is banned by [`glossary.md`](../spec/glossary.md) §3 (`FM-24`).

---

## 5 Verification layers

Every clause in [`register.md`](../spec/register.md) maps to an executable check in
[`conformance.md`](../spec/conformance.md). A change is not complete until every affected
gate exits `0` with zero skipped tests:

| Layer | Command | Proves |
|---|---|---|
| Corpus form & links | `node scripts/check-docs.mjs` | `FM-02`–`FM-06`, `FM-08`–`FM-10`, `FM-24`, zero broken links |
| ISO & copy ratchet | `bash scripts/verify-iso.sh` | All 11 ISO baselines (`PT-03`), `polish` sweep, WCAG 2.2 manifest |
| Workspace tests (`-D warnings`) | `RUSTFLAGS="-D warnings" cargo test --workspace -- --test-threads=4` | Unit, leak, portability, security, security parity, and differential suites |
| Opt-in ARM64 JIT tests | `RUSTFLAGS="-D warnings" cargo test --features jit -p perlrs-core --lib -- jit` | Checked ARM64 encoders, `MAX_JIT_PAGES`, aliasing guard (`VM-03`) |
| Hardened profile build | `cargo build --profile hardened` | `panic = "unwind"` release binary with `0` JIT symbols (`SE-04`) |
| Formal proofs | `bash scripts/verify-formal.sh` | Nightly Miri (`perlrs-core` + WASM ABI), Kani harnesses, Z3 TV, Verus spec (`SE-07`) |
| WebAssembly runtime | `bash scripts/verify-wasm.sh` | All 50 one-liners + clock + disasm in pure-Rust `wasmi` (`SE-06`) |
| Cross-target portability | `bash scripts/check-targets.sh` | All 23 OS, arch, 32-bit, big-endian, musl, BSD, Solaris, Windows, WASI targets (`PT-01`) |
| Official Perl 5 parity | `bash scripts/parity.sh --gate` | Official `t/` pure-Perl sweep and `re/re_tests` (`PT-02`) |
| Paired benchmarks | `bash benchmarks/bench.sh --assert-2x` | Core 50 `>= 2.0x` speedup and lighter RSS vs `/usr/bin/perl` (`PT-02`) |

Rules for new tests:
- Add a differential test in `tests/differential.rs` for any Classic Perl 5 semantic fix.
- Add a cycle/retention test in `tests/memory_leaks.rs` for any GC or pad lifecycle change.
- Add a negative capability or bounds test in `tests/security_parity.rs` for any sandbox,
  taint, regex budget, or FFI hardening change.
- Never weaken assertions, skip failing tests without user waiver, or alter benchmark
  workloads to force a green gate.

---

## See also

[`form.md`](form.md) for corpus shape rules,
[`quality.md`](quality.md) for ISO/IEC 25010 quality metrics,
[`iso-compliance.md`](iso-compliance.md) for ISO baselines, and
[`../spec/conformance.md`](../spec/conformance.md) for the claim-to-check matrix.
