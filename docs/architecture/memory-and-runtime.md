# Runtime internals — NaN-boxed Value, slot arena, cycle GC, and register VM

This chapter specifies the data representation, memory reclamation, bytecode dispatch, and
optional ARM64 loop JIT architecture of `perlrs` (`src/value.rs`, `src/gc.rs`,
`src/bytecode.rs`, `src/vm.rs`, `src/vm_hot.rs`, `src/jit.rs`).

Identifiers this document cites are registered in [`register.md`](../spec/register.md).

---

## 1 Sealed 64-bit NaN-boxed `Value` (`VM-01`)

`VM-01` Every VM register, array element, hash value, and lexical pad slot holds a sealed
64-bit `Value(u64)` (`#[repr(transparent)]`, private inner field, public `to_bits()`
accessor) that avoids heap allocation for common Perl scalars:

```text
IEEE-754 f64 (non-tagged):  any non-quiet-NaN float; NaN canonicalizes to 0x7FF8_0000_0000_0000
TAG_UNDEF:                  0x7FFC_0000_0000_0000
TAG_FALSE:                  0x7FFC_0000_0000_0001
TAG_INT (signed 48-bit):    0x7FFD_xxxx_xxxx_xxxx  (range: -2^47 ..= 2^47 - 1)
TAG_HEAP (GcId u32):        0x7FFE_0000_xxxx_xxxx  (arena slot index)
TAG_SSTR (0..=6 UTF-8 B):   0xFFF8..0xFFFE         (length in top 16 bits, bytes in low 48 bits)
```

Integers outside signed 48-bit bounds promote transparently to heap scalars (`ivsize=8`
and `use64bitint=define` even on 32-bit targets). All tag disjointness, NaN bijection,
i48 sign-extension, `GcId` round-trip, and `SmallStr` bounds invariants are modeled in
[`proofs/kani/value_nanbox.rs`](../../proofs/kani/value_nanbox.rs) and tested under Miri.

---

## 2 Contiguous slot arena and deterministic LIFO `DESTROY` (`GC-01`)

`GC-01` Heap-allocated Perl values (strings `> 6 B`, arrays, hashes, references, closures,
globs, filehandles, regexes, formats, blessed objects) reside in a contiguous `Heap` table
(`src/gc.rs`):

- Each entry is a `48 B` `Option<Slot>` combining a `16 B` `ObjHeader` (reference count,
  GC color/flags, stash ID, weak-ref bit) with the object payload.
- Freed indices return to an explicit `free_list: Vec<u32>` and advance a parallel
  `generations: Vec<u32>` table on both allocation and release.
- When a non-cyclic object's reference count reaches zero on lexical scope exit, `perlrs`
  invokes `DESTROY` immediately in deterministic LIFO order — matching Classic Perl 5
  resource cleanup without tracing stop-the-world pauses.

---

## 3 Zero-leak cycle collection and generational weak refs (`GC-02`, `GC-03`)

- `GC-02` Classic Perl 5 leaks reference cycles unless manually broken with
  `Scalar::Util::weaken`. `perlrs` pairs immediate reference counting with a **Bacon-Rajan
  trial-deletion collector** and an uncapped **`O(n)` closed-component fast collector** so
  cyclic hash graphs, cyclic arrays, blessed object cycles (running `DESTROY` prior to
  reclamation), and self-referencing closures remain flat in memory. Operators can inspect
  reclamation counts with `perlrs --gc-stats`.
- `GC-03` Weak references store `(GcId, generation)` pairs. Dereferencing checks
  `Heap::is_alive_gen(id, gen)` against the slot's live generation, preventing
  use-after-free and ABA aliasing after slot reuse. Slot liveness, generation monotonicity,
  and non-aliasing invariants are formalized in
  [`proofs/verus/gc_slot_invariants.rs`](../../proofs/verus/gc_slot_invariants.rs).

---

## 4 Tiered seeded hashes (`GC-04`)

`GC-04` Hash tables (`PerlHash`, `src/gc.rs`) promote across four compact representations as
key counts and key lengths grow while using randomized per-process / per-VM seeded hashing
(honoring `PERL_HASH_SEED` and `PERL_PERTURB_KEYS`) with zero `FxHash` or `rustc-hash`
dependencies:

- **`PerlHash::Small { entries: [(Value, Value); 4], len: u8 }`:** Inline flat array for
  tiny hashes and objects (`1..=3` entries) with zero map allocation.
- **`PerlHash::SmallKeys(SmallKeyMap)`:** Open-addressed map keyed directly by 64-bit
  inline `TAG_SSTR` words (`<= 6` bytes).
- **`PerlHash::MedKeys(MedKeyMap)`:** Open-addressed map storing inline 16-byte `MedKey`
  entries (`<= 15` bytes).
- **`PerlHash::Map(ArenaStrMap)`:** Contiguous arena-backed open-addressed storage for
  arbitrary-length UTF-8 keys with overflow-checked `try_reserve` allocation
  (`proofs/kani/gc_hash_bounds.rs`).

---

## 5 Register bytecode VM and inline caches (`VM-02`)

`VM-02` `perlrs-compiler` lowers Perl ASTs into fixed-width register instructions
(`Op <= 16 B`, asserted by `op_size_stays_compact`) operating on flat register windows:

- `BuiltinId::from_u16` uses safe, exhaustive matching with zero `std::mem::transmute`, and
  `Op::CallBuiltin` in `src/vm.rs` treats unknown IDs as fallible runtime errors.
- Hot opcodes execute in `perlrs-vm-hot` (`src/vm_hot.rs`) with monomorphic method inline
  caches, fused `ForIntStep` numeric loops, and an outlined `#[cold] #[inline(never)]`
  `check_limits_cold` helper so execution step and heap byte caps do not inflate hot CFG
  size.
- `IoObj` mediates stdin/stdout/stderr and raw descriptor reads/writes through
  `SysOpsIoHost` (`SE-02`), preserving capability isolation across both cold and hot paths.

---

## 6 Opt-in macOS ARM64 loop JIT (`VM-03`)

`VM-03` The native AArch64 loop JIT (`src/jit.rs`) is strictly opt-in via Cargo
`--features jit` and excluded from `default = []` in `Cargo.toml` and
`crates/perlrs-core/Cargo.toml` (`0` JIT symbols in default `release` and `hardened`
binaries):

- Compiles eligible integer and floating-point inner loops on `aarch64-apple-darwin`,
  falling back cleanly to the portable bytecode VM on deoptimization, overflow beyond
  48-bit integers, non-ARM64 targets, or `PERLRS_NO_JIT=1`.
- Enforces RAII `JitWriteGuard` W^X page toggling (`pthread_jit_write_protect_np`),
  `MAX_JIT_PAGES` allocation limits with reclamation on `Drop`, disjoint array `GcId`
  aliasing guards, and runtime-checked ARM64 encoders (zero release-stripped
  `debug_assert!`).
- Instruction encoding bijections, opcode disjointness, sign-extension, overflow deopt
  guards, and aliasing checks are proved `UNSAT` in
  [`proofs/z3/jit_arm64_tv.py`](../../proofs/z3/jit_arm64_tv.py).

---

## See also

[`overview.md`](overview.md) for the 8-crate workspace DAG and execution pipeline,
[`security-and-sandbox.md`](security-and-sandbox.md) for capability isolation and proofs,
and [`decisions.md`](decisions.md) for `ADR-01`, `ADR-02`, and `ADR-04`.
