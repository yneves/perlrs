# Security

## Reporting a vulnerability

Report a suspected security vulnerability through GitHub private vulnerability reporting on
`yneves/perlrs`. Do not open a public issue for an unpatched vulnerability.

Include the output of `perlrs -V`, the exact CLI flags or `RunConfig` settings in use, and
a minimal Perl script or input that reproduces the issue. Resolved vulnerabilities record
their regression test in `tests/security_parity.rs` and release entry in
[`CHANGELOG.md`](CHANGELOG.md).

## Supported versions

Only the current `main` branch tip and the latest tagged release are supported. Earlier
releases receive no separate backport window.

## Security architecture and boundaries

`perlrs` is designed to introduce zero memory-safety or sandbox vulnerabilities beyond
Classic Perl 5.34+, while offering capability-based isolation for embedded and untrusted
workloads ([`docs/architecture/security-and-sandbox.md`](docs/architecture/security-and-sandbox.md)):

- **Minimized trusted computing base (`SE-01`):** Safe crates and modules (`src/main.rs`,
  `src/cli.rs`, `src/bytecode.rs`, `src/intern.rs`, `src/regex_engine.rs`, `src/stdlib.rs`,
  `perlrs-frontend`, `perlrs-compiler`, `perlrs-regex-vm`) enforce
  `#![forbid(unsafe_code)]`. `src/vm.rs` (`<= 25`) and `src/vm_hot.rs` (`<= 30`) remain
  within mechanically tested `unsafe` budgets.
- **Capability `SysOps` mediation (`SE-02`):** Filesystem, network, DNS, process spawning,
  SysV IPC, DBM, `%ENV`, signal handling, raw file descriptors, stdio (`SysOpsIoHost`), and
  process exit route through the pluggable `SysOps` trait (`HostSysOps`,
  `RestrictedSysOps`, `DenyAllSysOps`).
- **Hardened execution profiles (`SE-04`):** `RunConfig::hardened()`, `--hardened`,
  `--sandboxed`, `--restricted`, and Cargo `[profile.hardened]` (`panic = "unwind"`) enforce
  step, heap, recursion, output, and allocation caps (`pack`, `sysread`, `sprintf`, `x`
  repeat), `-T` taint checks across OS sinks, and CVE-2016-1238 `@INC` parity.
- **Opt-in ARM64 JIT (`VM-03`):** The native AArch64 loop JIT is gated behind the opt-in
  `jit` Cargo feature and excluded from default release and hardened binaries (`0` JIT
  symbols in default builds). When enabled, it enforces RAII `JitWriteGuard` W^X switching,
  `MAX_JIT_PAGES` bounds, array aliasing checks, and Z3 SMT encoder validation.
- **CWE-377 and FFI bounds (`SE-05`):** Temporary files, `File::Temp`, and in-place `-i`
  edits use atomic `0600` CSPRNG creation; `fcntl` uses strict command allowlists; `ioctl`
  and SysV IPC validate direction bits and buffer sizes before crossing FFI.
- **Regex ReDoS and depth bounds (`RE-01`–`RE-03`):** Linear-time Tier 1/2 matching covers
  patterns without backreferences or lookarounds; Tier 3 backtracking enforces cumulative
  `MatchContext` step budgets and nesting depth limits; untrusted dynamic patterns cannot
  execute `(?{...})` or `(??{...})` code blocks.
- **Cross-VM isolation (`SE-03`):** Independent `Vm` instances share zero mutable
  thread-local or process-global state across `re 'eval'` trust, `%ENV`, charnames,
  `pack` pointer tables, and `threads::shared`.
- **Browser WebAssembly sandbox (`SE-06`):** `perlrs.wasm` executes inside an isolated Web
  Worker with `ALLOC_TABLE` pointer validation, host hash seeding (`wasm_seed_hash`), a
  5-second termination/respawn timeout, and zero filesystem or shell bindings.
- **In-process boundary:** A capability sandbox (`DenyAllSysOps` / `RestrictedSysOps`) is
  an in-process policy boundary, not operating-system container isolation. Run hostile
  workloads inside an OS container, seccomp filter, or microVM as well.

## Formal verification scope

Continuous verification in [`.github/workflows/security-formal.yml`](.github/workflows/security-formal.yml)
and [`scripts/verify-formal.sh`](scripts/verify-formal.sh) covers (`SE-07`):

- Nightly **Miri** on `perlrs-core` (`value` + `gc`) and host `wasm` C-ABI pointer tables.
- **Kani** bounded model checking harnesses (`proofs/kani/value_nanbox.rs`,
  `gc_hash_bounds.rs`, `ipc_bounds.rs`).
- **Z3 SMT** translation validation for ARM64 JIT encodings (`proofs/z3/jit_arm64_tv.py`).
- **Verus** GC slot liveness and generation ABA invariants (`proofs/verus/gc_slot_invariants.rs`).
- **libFuzzer** differential fuzzing against `/usr/bin/perl` (`fuzz/fuzz_targets/diff_perl5.rs`).

## Out of scope

- Scripts executed without `--hardened`, `--sandboxed`, or resource budgets that invoke
  standard Perl 5 system calls intentionally (`system`, `exec`, `open`, `unlink`).
- Host compromise outside the `perlrs` process boundary when no OS sandbox is used.
- Development scripts under `scripts/`, `benchmarks/`, and historical corpus files under
  `research/`.
