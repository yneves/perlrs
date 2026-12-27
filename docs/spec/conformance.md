# Conformance map — principle, owning document, and executable check

Every normative claim lives once in its owning document (`VM-05`) and is anchored here to
an executable command, Rust test, or formal verification harness without restating the law.

Identifiers this document cites are registered in [`register.md`](register.md).

---

## 1 Claim-to-check matrix

| Claim | Owning document | Executable check |
|---|---|---|
| One fact, one home | [`overview.md`](../architecture/overview.md) `VM-05`; [`standards.md`](../code/standards.md) | `node scripts/check-docs.mjs` |
| Corpus form and permanent clause register | [`form.md`](../code/form.md) `FM-02`–`FM-06`, `FM-08`–`FM-10`; [`register.md`](register.md) | `node scripts/check-docs.mjs` |
| Controlled vocabulary and identifier shapes | [`glossary.md`](glossary.md) `FM-24`; [`standards.md`](../code/standards.md) `FM-22` | `node scripts/check-docs.mjs`; `bash scripts/verify-iso.sh` |
| Sealed 64-bit NaN-boxed `Value(u64)` | [`memory-and-runtime.md`](../architecture/memory-and-runtime.md) `VM-01` | `tests/unit_core.rs` (`nan_boxing_ints_floats_undef_heap`); `proofs/kani/value_nanbox.rs` |
| Compact bytecode `Op <= 16 B` and fallible dispatch | [`memory-and-runtime.md`](../architecture/memory-and-runtime.md) `VM-02` | `perlrs-core` (`op_size_stays_compact`, `builtin_id_roundtrip`); `tests/security_parity.rs` |
| Opt-in ARM64 loop JIT, W^X, and Z3 TV | [`memory-and-runtime.md`](../architecture/memory-and-runtime.md) `VM-03` | `cargo test --features jit -p perlrs-core --lib -- jit`; `python3 proofs/z3/jit_arm64_tv.py` |
| Mach-O PGO orderfile layout budgets | [`overview.md`](../architecture/overview.md) `VM-04` | `scripts/macos.order`; `docs/iso/architecture.json` |
| ISO 42010 architecture decisions (`ADR-01`–`ADR-08`) | [`decisions.md`](../architecture/decisions.md) `VM-06` | `bash scripts/verify-iso.sh` (`architecture`) |
| Contiguous `48 B` slot arena and LIFO `DESTROY` | [`memory-and-runtime.md`](../architecture/memory-and-runtime.md) `GC-01` | `tests/differential.rs` (`diff_deterministic_destroy_lifo`) |
| Bacon-Rajan + `O(n)` closed-component cycle GC | [`memory-and-runtime.md`](../architecture/memory-and-runtime.md) `GC-02` | `tests/memory_leaks.rs` (`zero_leak_cyclic_hash_graphs`, `zero_leak_self_referencing_closures`, `blessed_cycle_runs_destroy_and_frees`) |
| Generational weak references and ABA safety | [`memory-and-runtime.md`](../architecture/memory-and-runtime.md) `GC-03` | `tests/unit_core.rs` (`bacon_rajan_cycle_collection_and_weak_ref_aba`); `proofs/verus/gc_slot_invariants.rs` |
| Seeded tiered hashes, zero `FxHash` / `rustc-hash` | [`memory-and-runtime.md`](../architecture/memory-and-runtime.md) `GC-04` | `tests/security_parity.rs` (`hashdos_seeded_and_redos_cumulative_budget_parity`, `structural_tcb_and_isolation_invariants_enforced_in_code`) |
| Linear-time Tier 1/2 regex ReDoS immunity | [`security-and-sandbox.md`](../architecture/security-and-sandbox.md) `RE-01` | `tests/unit_core.rs` (`two_tier_regex_and_translit`); `tests/security.rs` (`oversized_regex_rejected_within_limits`) |
| Cumulative backtracking budget and nesting cap | [`security-and-sandbox.md`](../architecture/security-and-sandbox.md) `RE-02` | `tests/security_parity.rs` (`r4_zero_width_regex_budget_cli_sandbox_clamping_and_semctl_g9_g10_g11`, `final_io_host_sysops_fcntl_ioctl_oom_and_regex_depth_g1_to_g5`) |
| Dynamic regex code-eval blocking and isolation | [`security-and-sandbox.md`](../architecture/security-and-sandbox.md) `RE-03` | `tests/security.rs` (`dynamic_regex_cannot_execute_code_eval`); `tests/security_parity.rs` (`cross_vm_tls_isolation_re_eval_charnames_pack_ptr_and_latin1_cache`) |
| `#![forbid(unsafe_code)]` and `unsafe` budgets | [`standards.md`](../code/standards.md) `SE-01` | `tests/security_parity.rs` (`structural_tcb_and_isolation_invariants_enforced_in_code`) |
| Capability `SysOps` and `SysOpsIoHost` mediation | [`security-and-sandbox.md`](../architecture/security-and-sandbox.md) `SE-02` | `tests/security_parity.rs` (`deny_all_fs_net_env_proc_ipc_signals_and_vm_hot_isolation`, `final_io_host_sysops_fcntl_ioctl_oom_and_regex_depth_g1_to_g5`) |
| Zero cross-VM mutable TLS/global state | [`security-and-sandbox.md`](../architecture/security-and-sandbox.md) `SE-03` | `tests/security_parity.rs` (`cross_vm_tls_isolation_re_eval_charnames_pack_ptr_and_latin1_cache`) |
| Hardened budgets, OOM caps, `-T`, CVE-2016-1238 | [`security-and-sandbox.md`](../architecture/security-and-sandbox.md) `SE-04` | `cargo build --profile hardened`; `tests/security_parity.rs` (`oom_caps_*`, `taint_mode_*`, `cve_2016_1238_*`) |
| CWE-377 atomic tempfiles and `fcntl`/`ioctl`/IPC bounds | [`security-and-sandbox.md`](../architecture/security-and-sandbox.md) `SE-05` | `tests/security_parity.rs` (`cwe_377_*`, `final_io_host_*`); `proofs/kani/ipc_bounds.rs` |
| WASM Worker sandbox, `ALLOC_TABLE`, zero `innerHTML` | [`security-and-sandbox.md`](../architecture/security-and-sandbox.md) `SE-06` | `bash scripts/verify-wasm.sh`; `cargo test --lib wasm`; `bash scripts/verify-iso.sh` |
| Formal verification and differential fuzzing | [`security-and-sandbox.md`](../architecture/security-and-sandbox.md) `SE-07` | `bash scripts/verify-formal.sh`; `fuzz/fuzz_targets/diff_perl5.rs` |
| 23-target `-D warnings` and zero external C deps | [`quality.md`](../code/quality.md) `PT-01` | `bash scripts/check-targets.sh`; `cargo test --test portability` |
| Differential parity, zero leaks, and Core 50 floor | [`quality.md`](../code/quality.md) `PT-02` | `cargo test --workspace`; `bash scripts/parity.sh --gate`; `bash benchmarks/bench.sh --assert-2x` |
| 11 ISO baselines and monotonic `--prev` ratchet | [`iso-compliance.md`](../code/iso-compliance.md) `PT-03` | `bash scripts/verify-iso.sh` |

---

## See also

[`register.md`](register.md) for the full clause register,
[`../code/standards.md`](../code/standards.md) for test layers, and
[`../code/iso-compliance.md`](../code/iso-compliance.md) for ISO verification.
