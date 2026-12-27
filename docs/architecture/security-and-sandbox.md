# Security architecture — capability SysOps, TCB isolation, and formal proofs

This chapter specifies the capability boundary, isolation guarantees, regex safety bounds,
WASM C-ABI defenses, and formal verification harnesses enforced by `perlrs` (complementing
[`SECURITY.md`](../../SECURITY.md)). Every invariant listed here is verified continuously
in `tests/security.rs`, `tests/security_parity.rs`, and `scripts/verify-formal.sh`.

Identifiers this document cites are registered in [`register.md`](../spec/register.md).

---

## 1 Capability `SysOps` mediation (`SE-02`)

`SE-02` Every OS-visible side effect across the parser, compiler, GC `IoObj`, VM, hot VM,
builtins, stdlib, and `perlfunc_ext` routes through `Arc<dyn SysOps>`
(`crates/perlrs-sys/src/sysops.rs`) and `SysOpsIoHost` (`src/gc.rs`):

| Policy implementation | Allowed effects | Intended deployment |
|---|---|---|
| `HostSysOps` | Full host OS parity with Classic Perl 5 | Standard local CLI scripts |
| `RestrictedSysOps` | Basic filesystem I/O; denies `exec`, `system`, `fork`, `kill`, raw `syscall`, `ioctl`, SysV IPC, DBM, signals, and escape hatches | `--restricted` semi-trusted automation |
| `DenyAllSysOps` | Denies all FS, network, DNS, process, IPC, DBM, `%ENV`, signal, raw FD, stdio, and exit calls with `EPERM` | `--sandboxed`, browser WASM, libFuzzer, embedded hosts |

Covered sinks include `open`, `sysopen`, `unlink`, `rename`, `mkdir`, `rmdir`, `chdir`,
`File::Temp`, `File::Path::remove_tree`, `Time::HiRes::sleep`, `IO::Socket::INET`/
`UNIX`, `inet_aton`, `pipe`, `flock`, `select`, `socketpair`, `setsockopt`/`getsockopt`,
`shutdown`, `send`/`recv`, `dup`/`dup2`, `fcntl`, `ioctl`, `ftruncate`, `getpgrp`,
`getpriority`, `getuid`/`geteuid`, `times`, `threads->create`, `CORE::dump`, and
`POSIX::_exit` (converted into a catchable runtime error rather than terminating an
embedded host process).

---

## 2 Cross-VM isolation (`SE-03`)

`SE-03` Independent `Vm` instances share zero mutable thread-local or process-global state:

- Per-VM `%ENV` mutations never invoke process-global `std::env::set_var` or
  `std::env::remove_var` (preventing multi-threaded POSIX environment UB).
- Regex `use re 'eval'` trust sets (`RE_EVAL_TRUSTED_QRS`), charnames caches, `pack`
  pointer tables, Latin-1 write buffers, `threads::shared` stores, and user Unicode
  property caches are scoped strictly per VM rather than stored in process globals.

---

## 3 Hardened profiles, OOM caps, taint, and FFI bounds (`SE-04`, `SE-05`)

- `SE-04` `RunConfig::hardened()` (`--hardened`, `--sandboxed`, `--restricted`) and Cargo
  `[profile.hardened]` (`panic = "unwind"`) enforce bounded execution steps (`max_steps`),
  heap memory (`max_heap_bytes`), call depth (`max_depth`), output volume
  (`max_output_bytes`), and allocation ceilings across `pack`/`unpack` (including empty
  group repeat caps), `sysread`, `recv`, `vec`, `read`, `sprintf` precision, array extend,
  and `x` repetition. Classic Perl `-T` taint mode (including automatic setuid/setgid
  tainting and `Scalar::Util::tainted`) blocks tainted operands at OS sinks, and `@INC`
  omits `.` per CVE-2016-1238.
- `SE-05` Temporary files (`File::Temp::tempfile`, `tempdir`, anonymous `open`, and
  in-place `perl -i` edits) use atomic `O_CREAT | O_EXCL` `0600` creation with CSPRNG
  names to prevent CWE-377 symlink races. `os_fcntl_int` and `os_fcntl_buf` enforce strict
  command allowlists and `sizeof(libc::flock)` checks; `os_ioctl_int` rejects
  pointer-bearing direction bits (`IOC_IN`/`IOC_OUT`); SysV `shmread`/`shmwrite`/
  `msgrcv`/`msgsnd`/`semop`/`semctl` enforce checked arithmetic and a 16 MiB transfer cap
  (`proofs/kani/ipc_bounds.rs`).

---

## 4 Three-tier regex safety (`RE-01`–`RE-03`)

- `RE-01` Tier 1 (SIMD literal / substring fast paths) and Tier 2 (linear-time NFA/DFA
  `regex` engine) execute patterns free of backreferences and lookarounds in linear time,
  providing worst-case ReDoS immunity.
- `RE-02` Tier 3 backtracking (`src/regex_engine.rs`, `src/regex_vm.rs`) threads a
  cumulative `MatchContext` step budget across `/g` loops, zero-width retries, and
  postponed `(??{...})` evaluations, and enforces parenthesis nesting depth caps (`<= 200`
  in `check_regex_paren_nesting` and `<= 128` in `MiniCompiler`) to prevent stack overflow.
- `RE-03` Dynamic untrusted regex patterns cannot execute `(?{...})` or `(??{...})` code
  blocks unless explicitly trusted at compile time under `use re 'eval'`, isolated per VM.

---

## 5 Browser WebAssembly sandbox (`SE-06`)

`SE-06` `src/wasm.rs` exposes a minimal zero-dependency C-ABI (`wasm_alloc`,
`wasm_dealloc`, `wasm_run`, `wasm_result_copy`, `wasm_seed_hash`):

- All host allocations are tracked in `ALLOC_TABLE`, rejecting zero-size, oversized,
  forged, double-free, and mismatched-length pointers (verified under nightly Miri).
- `wasm_run` executes exclusively under `DenyAllSysOps` with bounded step and memory caps,
  and hosts can inject cryptographic hash entropy via `wasm_seed_hash` (in addition to
  non-static SplitMix64 seeding on `wasm32`).
- `web/worker.js` runs `perlrs.wasm` in a dedicated Web Worker with a 5-second timeout and
  instant terminate/respawn; `web/app.js` renders output strictly via DOM text APIs with
  zero `innerHTML` or `eval` sinks.

---

## 6 Formal verification and differential fuzzing (`SE-07`)

`SE-07` Continuous formal and fuzz verification runs via
[`scripts/verify-formal.sh`](../../scripts/verify-formal.sh) and
[`.github/workflows/security-formal.yml`](../../.github/workflows/security-formal.yml):

| Method | Artifact | Verified properties |
|---|---|---|
| Nightly Miri | `cargo +nightly miri test -p perlrs-core --lib -- value gc` & `--lib wasm` | Pointer provenance, aliasing, NaN-box layout, GC slots, WASM `ALLOC_TABLE` |
| Kani BMC | `proofs/kani/{value_nanbox,gc_hash_bounds,ipc_bounds}.rs` | Exhaustive tag disjointness, hash arena arithmetic, SysV IPC and `ioctl` bounds |
| Z3 SMT | `proofs/z3/jit_arm64_tv.py` | 23 `UNSAT` ARM64 JIT encoder, opcode disjointness, sign-ext, overflow, aliasing proofs |
| Verus spec | `proofs/verus/gc_slot_invariants.rs` | Slot liveness, free-list uniqueness, generation ABA monotonicity, `resolve_hash_mut` non-aliasing |
| libFuzzer | `fuzz/fuzz_targets/diff_perl5.rs` | Differential fuzzing of sandboxed `perlrs` against `/usr/bin/perl` |

---

## See also

[`../../SECURITY.md`](../../SECURITY.md) for vulnerability disclosure and scope,
[`../code/standards.md`](../code/standards.md) for `SE-01` unsafe budgets, and
[`decisions.md`](decisions.md) for `ADR-03`, `ADR-06`, and `ADR-07`.
