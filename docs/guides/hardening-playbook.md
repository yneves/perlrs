# Hardening Playbook — security, performance, and conformance workflow

This guide documents the end-to-end engineering workflow used to harden `perlrs` across
security, formal verification, performance, portability, and Classic Perl 5 conformance. It
ties together the repository verification scripts, structural test gates, and stopping rules
without duplicating architecture or specification law (`VM-05`).

Identifiers cited here are registered in [`docs/spec/register.md`](../spec/register.md) and
anchored to checks in [`docs/spec/conformance.md`](../spec/conformance.md).

## 1. Prerequisites and workflow scope

Run this workflow when changing the virtual machine, bytecode compiler, lexer/parser, regex
engine, garbage collector, `SysOps` boundary, WebAssembly ABI, or opt-in ARM64 JIT.

- **Required tools:** Stable Rust `>= 1.82`, Node.js `20+`, Python 3, and system
  `/usr/bin/perl` (`v5.34.1` differential reference).
- **Strict formal verification tools (`SE-07`):** Nightly Rust with `miri`, `kani`, `z3`
  Python bindings, and `verus` (checked with zero skips by
  [`scripts/verify-formal.sh`](../../scripts/verify-formal.sh) `--strict`).
- **Workspace hygiene:** Follow [`docs/code/standards.md`](../code/standards.md) and
  coordinate multi-file work in disjoint lanes under `git fly` clearances.

## 2. Plan-first audit and pre-flight re-baseline

Before editing runtime code for a multi-module hardening pass, lock the baseline and verify
that every check is non-vacuous:

1. **Inventory the real surface:** Measure `unsafe` blocks, `extern "C"` declarations,
   `transmute` calls, `.unwrap()`/`.expect()` sites, hash-table crates, and cross-VM
   `thread_local!`/static state across all 8 workspace crates.
2. **Build an acyclic, disjoint-file task graph:** Partition each wave so parallel workers
   never edit overlapping files, and confirm every task's verification check fails at `HEAD`
   before writing code.
3. **Re-baseline after concurrent merges:** If `HEAD` moves before execution, re-scan new
   files and crates (such as split hot-loop modules or new `Cargo.toml` manifests) to catch
   compile-order inversions, newly added sinks, and silently vacuous checks (for example,
   verifying seeded mixing inside hash functions rather than only checking for an env-var
   identifier).
4. **Retire temporary plans on completion:** Never leave open vulnerability trackers under
   `docs/security/`; convert every finding into permanent tests in
   [`tests/security_parity.rs`](../../tests/security_parity.rs) and
   [`tests/security_parity_pragmas.rs`](../../tests/security_parity_pragmas.rs).

## 3. Security and formal verification pillar (`SE-01`–`SE-07`)

Formal methods eliminate whole bug classes (memory safety, bit-layout aliasing, bounds
arithmetic, JIT encoding errors, and slot-reuse ABA) while capability boundaries, budgets,
and differential fuzzing close semantic and algorithmic DoS gaps.

### Structural TCB and isolation gates

[`tests/security_parity.rs`](../../tests/security_parity.rs) enforces TCB and isolation
invariants directly against source files (`structural_tcb_and_isolation_invariants_enforced_in_code`):

- `#![forbid(unsafe_code)]` across all 9 safe crates and modules (`SE-01`).
- Strict `unsafe {` budgets on `src/vm.rs` (`<= 25`) and `src/vm_hot.rs` (`<= 30`), with
  zero net additions on hardening commits.
- Single `SysOps` and `SysOpsIoHost` chokepoint (`SE-02`) banning ambient `Command::new`,
  `std::fs::`, `std::env::set_var`/`vars_os`, raw POSIX FFI, `std::process::exit`, and
  un-gated `std::thread::spawn` outside `HostSysOps`.
- Zero cross-VM mutable TLS or process-global caches (`SE-03`), zero `rustc-hash`/`FxHash`
  dependencies (`GC-04`), sealed `Value(u64)` (`VM-01`), opt-in `jit` excluded from default
  builds (`VM-03`), CWE-377 `0600` CSPRNG tempfiles (`SE-05`), and WebAssembly `ALLOC_TABLE`
  pointer validation (`SE-06`).

### Five-layer formal and fuzzing stack

Run all four formal provers in fail-closed mode (`0` skips) and exercise the sandboxed
differential fuzzer:

```bash
# Strict formal verification: Miri, Kani (value/gc/ipc), Z3 ARM64 TV, Verus GC slots
bash scripts/verify-formal.sh --strict

# WebAssembly build and 51-check pure-Rust wasmi verification
./scripts/build-wasm.sh
bash scripts/verify-wasm.sh

# Hardened unwind profile and zero-JIT symbol check
cargo build --profile hardened
nm -gU target/hardened/perlrs | grep -c 'perlrs_jit' || true
```

| Layer | Artifact | Bug classes covered |
|---|---|---|
| Nightly Miri | `perlrs-core` (`value`, `gc`) and `wasm` ABI | Provenance, aliasing UB, `ALLOC_TABLE` bounds |
| Kani BMC | `proofs/kani/{value_nanbox,gc_hash_bounds,ipc_bounds}.rs` | Tag disjointness, `u32` arena math, SysV IPC/ioctl limits |
| Z3 SMT | [`proofs/z3/jit_arm64_tv.py`](../../proofs/z3/jit_arm64_tv.py) | ARM64 encoder bijection, overflow deopt, slot aliasing |
| Verus | [`proofs/verus/gc_slot_invariants.rs`](../../proofs/verus/gc_slot_invariants.rs) | Arena well-formedness, free-list uniqueness, generation ABA |
| libFuzzer | [`fuzz/fuzz_targets/diff_perl5.rs`](../../fuzz/fuzz_targets/diff_perl5.rs) | Sandboxed crash safety (`DenyAllSysOps`) and Perl 5 stdout parity |

## 4. Performance, memory, and portability pillar (`VM-01`–`VM-04`, `GC-01`–`GC-04`, `PT-01`–`PT-02`)

Run paired speed, RSS, leak, and cross-target gates on the same commits as security changes
so hardening never silently erodes performance or portability.

```bash
# Paired Core 50 speedup (>= 2.0x) and RSS comparison (default and no-JIT)
bash benchmarks/bench.sh --assert-2x
PERLRS_NO_JIT=1 bash benchmarks/bench.sh --assert-2x

# Deterministic N vs 10N zero-leak cycle and pad-retention tests
cargo test --test memory_leaks

# Cross-target compilation across all 23 OS/architecture/WASM targets (-D warnings)
bash scripts/check-targets.sh
```

- **Paired anti-noise measurement:** [`benchmarks/bench.sh`](../../benchmarks/bench.sh)
  runs 1 warmup plus 5 interleaved A/B trials (median wall time), measures peak RSS
  separately with `/usr/bin/time -l`, and requires exact `stdout` parity
  ([`benchmarks/README.md`](../../benchmarks/README.md)).
- **Paired-scale leak invariants:** [`tests/memory_leaks.rs`](../../tests/memory_leaks.rs)
  compares `N` vs `10N` iterations, asserting `live_objects(10N) <= live_objects(N)`,
  `live_string_bytes(10N) <= live_string_bytes(N)`, `cycles_collected > 0` on cyclic graphs,
  and `cycles_collected == 0` on acyclic churn.
- **Hot-path layout discipline:** Keep `Op <= 16 B` (`VM-02`), outline budget checks into
  `#[cold] #[inline(never)]` helpers, enforce Mach-O `__text_boot <= 16,384 B` and
  `__text_hot <= 196,608 B` (`VM-04`), and quantify any `--profile hardened` overhead
  explicitly rather than weakening benchmark workloads.

## 5. Conformance and differential oracle pillar (`PT-02`, `RE-01`–`RE-03`)

Combine broad official corpus sweeps with targeted adversarial micro-probes against system
`/usr/bin/perl` (`v5.34.1`):

```bash
# Official Perl 5.34.1 pure-Perl sweep and 1,587-case regex parity gate
bash scripts/parity.sh --gate

# Permanent differential and pragma security-parity suites
RUSTFLAGS="-D warnings" cargo test --test differential --test security_parity --test security_parity_pragmas
```

1. **Anti-fake-skip calibration:** [`scripts/parity.sh`](../../scripts/parity.sh) re-runs
   every `1..0 # Skip` file against live `/usr/bin/perl` to distinguish legitimate skip-alls
   from hidden failures, validates exact TAP plans (`1..N`), flags crashes (`SIGABRT`,
   `SIGSEGV`, exit `101`), and requires `100.0%` baseline pass on `t/re/re_tests`.
2. **Adversarial micro-probe pattern:** Test combinatorial matrices (`active` vs
   `overridden` modes, boundary inputs, and `--sandboxed` RSS caps) across `debug`,
   `release`, `hardened`, and `PERLRS_NO_JIT=1`, requiring matching exit classes and exact
   `stdout`.
3. **Promote every closed gap:** Minimize each divergence to a self-contained reproducer,
   fix the root cause in the owning crate, and add a permanent regression test in
   [`tests/differential.rs`](../../tests/differential.rs),
   [`tests/security_parity.rs`](../../tests/security_parity.rs), or
   [`tests/security_parity_pragmas.rs`](../../tests/security_parity_pragmas.rs).

## 6. Eight-track signoff and stopping criteria (`PT-01`–`PT-03`, `FM-02`–`FM-06`, `FM-08`–`FM-10`, `FM-24`)

Iterate inner fixes quickly on `debug` builds and targeted probes. Reserve the full
8-track signoff matrix for wave boundaries and pre-push landing so fat-LTO rebuilds do not
stall inner-loop progress:

| Track | Command / scope | Exit requirement |
|---|---|---|
| 0 — Static / TCB / ISO | `node scripts/check-docs.mjs`, `bash scripts/verify-iso.sh`, `cargo deny check advisories`, `git fly map-check .fly/repo.map.fbw --repo . --strict` | `0` violations, `11/11` ISO pass |
| 1A — Workspace tests | `RUSTFLAGS="-D warnings" cargo test --workspace -- --test-threads=4` (plus `--features jit`, `PERLRS_NO_JIT=1`, `--doc`) | `0` failures, `0` warnings, `0` `#[ignore]` |
| 1W — WebAssembly | `./scripts/build-wasm.sh && bash scripts/verify-wasm.sh` | `51/51` pass |
| 1B — Release (`0` JIT) | `cargo build --release`, `0` JIT symbols, `__text_hot <= 196,608 B`, `benchmarks/bench.sh --assert-2x`, `scripts/parity.sh --gate` | `0` regressions, `1587/1587` `re_tests` |
| 2 — Formal proofs | `bash scripts/verify-formal.sh --strict` | `0` skips, `0` UB, all provers green |
| 3 — Hardened profile | `cargo build --profile hardened`, `0` JIT symbols, parity and probe sweeps | `0` failures |
| 4 — Cross-targets | `bash scripts/check-targets.sh` | `23/23` targets compile warning-free |
| 5 — Debug parity | Full differential probe battery and `scripts/parity.sh --gate` on debug binary | `0` failures |

### Stopping criteria for adversarial verification loops

- **Separate security convergence from synthetic grammar tails:** Once all `SE`, `VM`, `GC`,
  `RE`, `PT`, and `FM` gates are green with zero skips and zero regressions, do not allow
  non-security synthetic parser permutations to block release indefinitely.
- **Detect combinatorial fractals:** If consecutive blind-verification rounds confirm 100%
  closure of prior reproducers while generating new adjacent permutations of the same
  architectural mismatch (for example, emulating mid-lexing `BEGIN` pragma mutation with
  speculative dual-mode parsing), halt ad-hoc patching. Either stop at the verified boundary
  or schedule a clean architectural refactor that resolves the root pipeline mismatch.

## Troubleshooting

- **Formal verification reports missing provers:** Install the missing tool (`miri`, `kani`,
  `z3`, or `verus`) before re-running `bash scripts/verify-formal.sh --strict`; never waive
  a skipped prover in release signoff.
- **Dual LTO rebuilds dominate iteration time:** Run targeted `cargo test` and debug probes
  while iterating, and run `--release` plus `--profile hardened` once at pre-land signoff.
- **Documentation or ISO gate fails:** Run `node scripts/check-docs.mjs` and
  `bash scripts/verify-iso.sh` directly to locate broken links (`FM-04`), retired terms
  (`FM-24`), or wrapping/character errors (`FM-08`, `FM-09`).

## See also

[`contributing.md`](contributing.md) for the repository map and local gates,
[`quickstart.md`](quickstart.md) for CLI sandboxing and WASM usage,
[`../architecture/security-and-sandbox.md`](../architecture/security-and-sandbox.md) for
security architecture (`SE-02`–`SE-07`), and
[`../code/standards.md`](../code/standards.md) for TCB budgets (`SE-01`) and verification
layers.
