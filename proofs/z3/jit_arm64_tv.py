#!/usr/bin/env python3
"""Z3 SMT translation-validation proofs for the AArch64 loop JIT in `src/jit.rs`.

Verifies four core soundness properties via `z3.Solver()` (`unsat` refutation checks):
1. Load/store immediate encoding & decoding bijection (`ldr_x_imm`, `str_x_imm`,
   `ldr_d_imm`, `str_d_imm`) for 8-byte aligned offsets with `imm12 <= 0xFFF`.
2. Logical bitmask immediate equivalence (`orr_x_bit` -> `1 << bit`,
   `and_x_not_bit` -> `~(1 << bit)`) and `orr_x_lsl` shift range `< 64`.
3. Signed 48-bit inline-int (`sbfx_48`) and 64-bit `ADDS`/`SUBS` + `B.VS` overflow
   deopt guard soundness against exact unbounded integer arithmetic.
4. `FloatForLoop::run` disjoint `ArrSlot` aliasing check (`seen_aids` guard across
   up to `MAX_ARRAY_SLOTS = 8` array tables).
"""

import sys

try:
    from z3 import (
        And,
        BitVec,
        BitVecVal,
        Extract,
        LShR,
        Not,
        Or,
        RotateRight,
        SignExt,
        Solver,
        UGT,
        ULE,
        ULT,
        ZeroExt,
        unsat,
    )
except ImportError as exc:
    sys.stderr.write(
        "ERROR: Python package `z3-solver` is required to run proofs/z3/jit_arm64_tv.py\n"
        f"ImportError: {exc}\n"
    )
    sys.exit(2)


INT48_MIN = -(1 << 47)
INT48_MAX = (1 << 47) - 1
MAX_ARRAY_SLOTS = 8


def assert_unsat(name: str, solver: Solver) -> None:
    """Assert that a negation query is UNSAT (i.e. the property holds universally)."""
    result = solver.check()
    if result != unsat:
        model = solver.model() if str(result) == "sat" else None
        raise AssertionError(f"Z3 proof obligation FAILED: {name} ({result}) model={model}")
    print(f"[PASS] {name}: UNSAT (proved)")


def prove_ldst_imm_bijection() -> None:
    """Verify `ldr_x_imm`, `str_x_imm`, `ldr_d_imm`, `str_d_imm` encoding & decoding bijection."""
    opcodes = {
        "ldr_x_imm": 0xF940_0000,
        "str_x_imm": 0xF900_0000,
        "ldr_d_imm": 0xFD40_0000,
        "str_d_imm": 0xFD00_0000,
    }

    rt = BitVec("rt", 32)
    rn = BitVec("rn", 32)
    byte_off = BitVec("byte_off", 32)

    valid_regs = And(ULE(rt, BitVecVal(31, 32)), ULE(rn, BitVecVal(31, 32)))
    aligned = (byte_off & BitVecVal(7, 32)) == BitVecVal(0, 32)
    imm12 = LShR(byte_off, 3)
    in_range = ULE(imm12, BitVecVal(0xFFF, 32))

    encoded_words = {}
    for name, base in opcodes.items():
        base_bv = BitVecVal(base, 32)
        insn = base_bv | (imm12 << BitVecVal(10, 32)) | (rn << BitVecVal(5, 32)) | rt
        encoded_words[name] = insn

        # 1a. Bijective decode of opcode, rt, rn, and byte_off for all valid inputs.
        dec_opcode = insn & BitVecVal(0xFFC0_0000, 32)
        dec_imm12 = LShR(insn, 10) & BitVecVal(0xFFF, 32)
        dec_rn = LShR(insn, 5) & BitVecVal(0x1F, 32)
        dec_rt = insn & BitVecVal(0x1F, 32)
        dec_byte_off = dec_imm12 << BitVecVal(3, 32)

        s = Solver()
        s.add(valid_regs, aligned, in_range)
        s.add(
            Or(
                dec_opcode != base_bv,
                dec_rt != rt,
                dec_rn != rn,
                dec_byte_off != byte_off,
            )
        )
        assert_unsat(f"{name}_encode_decode_bijection", s)

        # 1b. Guard rejects every unaligned or out-of-range offset (> 0xFFF * 8 = 0x7FF8).
        accepted = And(aligned, in_range)
        s_guard = Solver()
        s_guard.add(accepted)
        s_guard.add(Or((byte_off & BitVecVal(7, 32)) != 0, UGT(byte_off, BitVecVal(0x7FF8, 32))))
        assert_unsat(f"{name}_rejects_unaligned_or_overflow_offset", s_guard)

    # 1c. Pairwise opcode disjointness across all four load/store encoders.
    names = list(opcodes.keys())
    for i in range(len(names)):
        for j in range(i + 1, len(names)):
            s_disj = Solver()
            s_disj.add(valid_regs, aligned, in_range)
            s_disj.add(encoded_words[names[i]] == encoded_words[names[j]])
            assert_unsat(f"opcode_disjoint_{names[i]}_vs_{names[j]}", s_disj)


def prove_bitmask_imm_encoding() -> None:
    """Verify `orr_x_bit`, `and_x_not_bit`, and `orr_x_lsl` ARM64 encodings for bit/shift < 64."""
    rd = BitVec("rd", 32)
    rn = BitVec("rn", 32)
    rm = BitVec("rm", 32)
    bit = BitVec("bit", 32)

    valid_regs = And(
        ULE(rd, BitVecVal(31, 32)),
        ULE(rn, BitVecVal(31, 32)),
        ULE(rm, BitVecVal(31, 32)),
    )
    valid_bit = ULT(bit, BitVecVal(64, 32))

    # 2a. `orr_x_bit`: N=1, imms=0, immr=(64 - bit) & 63 => DecodeBitMasks == (1 << bit).
    immr_orr = (BitVecVal(64, 32) - bit) & BitVecVal(63, 32)
    insn_orr = (
        BitVecVal(0xB240_0000, 32)
        | (immr_orr << BitVecVal(16, 32))
        | (rn << BitVecVal(5, 32))
        | rd
    )
    # ARM64 logical immediate decoding for N=1, imms=0: single 1-bit rotated right by immr.
    decoded_mask_orr = RotateRight(BitVecVal(1, 64), ZeroExt(32, immr_orr))
    expected_mask_orr = BitVecVal(1, 64) << ZeroExt(32, bit)

    s_orr = Solver()
    s_orr.add(valid_regs, valid_bit)
    s_orr.add(
        Or(
            decoded_mask_orr != expected_mask_orr,
            (insn_orr & BitVecVal(0x1F, 32)) != rd,
            (LShR(insn_orr, 5) & BitVecVal(0x1F, 32)) != rn,
            (LShR(insn_orr, 16) & BitVecVal(0x3F, 32)) != immr_orr,
            (insn_orr & BitVecVal(0xFFC0_FC00, 32)) != BitVecVal(0xB240_0000, 32),
        )
    )
    assert_unsat("orr_x_bit_decode_and_mask_equivalence", s_orr)

    # 2b. `and_x_not_bit`: N=1, imms=62 (0x3E), immr=(63 - bit) & 63 => DecodeBitMasks == ~(1 << bit).
    immr_and = (BitVecVal(63, 32) - bit) & BitVecVal(63, 32)
    insn_and = (
        BitVecVal(0x9240_F800, 32)
        | (immr_and << BitVecVal(16, 32))
        | (rn << BitVecVal(5, 32))
        | rd
    )
    # ARM64 logical immediate decoding for N=1, imms=62: 63 ones (0x7FFF_..._FFFF) ROR immr.
    decoded_mask_and = RotateRight(BitVecVal(0x7FFF_FFFF_FFFF_FFFF, 64), ZeroExt(32, immr_and))
    expected_mask_and = ~(BitVecVal(1, 64) << ZeroExt(32, bit))

    s_and = Solver()
    s_and.add(valid_regs, valid_bit)
    s_and.add(
        Or(
            decoded_mask_and != expected_mask_and,
            (insn_and & BitVecVal(0x1F, 32)) != rd,
            (LShR(insn_and, 5) & BitVecVal(0x1F, 32)) != rn,
            (LShR(insn_and, 16) & BitVecVal(0x3F, 32)) != immr_and,
            (insn_and & BitVecVal(0xFFC0_FC00, 32)) != BitVecVal(0x9240_F800, 32),
        )
    )
    assert_unsat("and_x_not_bit_decode_and_mask_equivalence", s_and)

    # 2c. `orr_x_lsl`: shift in 0..64 encodes cleanly with zero field overlap.
    insn_lsl = (
        BitVecVal(0xAA00_0000, 32)
        | (rm << BitVecVal(16, 32))
        | (bit << BitVecVal(10, 32))
        | (rn << BitVecVal(5, 32))
        | rd
    )
    s_lsl = Solver()
    s_lsl.add(valid_regs, valid_bit)
    s_lsl.add(
        Or(
            (insn_lsl & BitVecVal(0x1F, 32)) != rd,
            (LShR(insn_lsl, 5) & BitVecVal(0x1F, 32)) != rn,
            (LShR(insn_lsl, 10) & BitVecVal(0x3F, 32)) != bit,
            (LShR(insn_lsl, 16) & BitVecVal(0x1F, 32)) != rm,
            (insn_lsl & BitVecVal(0xFFE0_0000, 32)) != BitVecVal(0xAA00_0000, 32),
        )
    )
    assert_unsat("orr_x_lsl_field_bijection", s_lsl)


def prove_i48_add_sub_overflow_deopt_soundness() -> None:
    """Verify `sbfx_48` sign extension and `ADDS`/`SUBS` + `B.VS` overflow deopt soundness."""
    # 3a. `sbfx_48` on a TAG_INT NaN-boxed Value equals Rust `((raw << 16) >> 16)` in INT48_MIN..=INT48_MAX.
    payload48 = BitVec("payload48", 48)
    nanboxed = BitVecVal(0x7FFD_0000_0000_0000, 64) | ZeroExt(16, payload48)
    sbfx_out = SignExt(16, Extract(47, 0, nanboxed))
    rust_shift_out = (nanboxed << BitVecVal(16, 64)) >> BitVecVal(16, 64)  # arithmetic shift

    s_sbfx = Solver()
    s_sbfx.add(
        Or(
            sbfx_out != rust_shift_out,
            sbfx_out < BitVecVal(INT48_MIN, 64),
            sbfx_out > BitVecVal(INT48_MAX, 64),
        )
    )
    assert_unsat("sbfx_48_matches_rust_inline_i48_sign_extend", s_sbfx)

    # 3b. ARM64 `ADDS Xd, Xn, Xm` + `B.VS deopt`: whenever V == 0, 64-bit result equals exact Z sum.
    a = BitVec("a", 64)
    b = BitVec("b", 64)
    add_res = a + b
    a_sign = Extract(63, 63, a)
    b_sign = Extract(63, 63, b)
    add_sign = Extract(63, 63, add_res)
    add_v_flag = And(a_sign == b_sign, add_sign != a_sign)

    exact_add = SignExt(1, a) + SignExt(1, b)
    s_add = Solver()
    s_add.add(Not(add_v_flag))
    s_add.add(exact_add != SignExt(1, add_res))
    assert_unsat("adds_x_b_vs_deopt_guard_soundness", s_add)

    # 3c. ARM64 `SUBS Xd, Xn, Xm` + `B.VS deopt`: whenever V == 0, 64-bit result equals exact Z diff.
    sub_res = a - b
    sub_sign = Extract(63, 63, sub_res)
    sub_v_flag = And(a_sign != b_sign, sub_sign != a_sign)

    exact_sub = SignExt(1, a) - SignExt(1, b)
    s_sub = Solver()
    s_sub.add(Not(sub_v_flag))
    s_sub.add(exact_sub != SignExt(1, sub_res))
    assert_unsat("subs_x_b_vs_deopt_guard_soundness", s_sub)

    # 3d. Signed 48-bit operands: ADDS/SUBS never overflow 64-bit registers, and the 48-bit
    # range guard (`INT48_MIN..=INT48_MAX`) is exact for inline-i48 vs BigInt promotion.
    in_i48_a = And(a >= BitVecVal(INT48_MIN, 64), a <= BitVecVal(INT48_MAX, 64))
    in_i48_b = And(b >= BitVecVal(INT48_MIN, 64), b <= BitVecVal(INT48_MAX, 64))

    s_i48_add = Solver()
    s_i48_add.add(in_i48_a, in_i48_b)
    add_fits_i48 = And(
        add_res >= BitVecVal(INT48_MIN, 64),
        add_res <= BitVecVal(INT48_MAX, 64),
    )
    exact_add_fits_i48 = And(
        exact_add >= BitVecVal(INT48_MIN, 65),
        exact_add <= BitVecVal(INT48_MAX, 65),
    )
    s_i48_add.add(Or(add_v_flag, add_fits_i48 != exact_add_fits_i48))
    assert_unsat("i48_add_overflow_guard_and_bigint_boundary", s_i48_add)

    s_i48_sub = Solver()
    s_i48_sub.add(in_i48_a, in_i48_b)
    sub_fits_i48 = And(
        sub_res >= BitVecVal(INT48_MIN, 64),
        sub_res <= BitVecVal(INT48_MAX, 64),
    )
    exact_sub_fits_i48 = And(
        exact_sub >= BitVecVal(INT48_MIN, 65),
        exact_sub <= BitVecVal(INT48_MAX, 65),
    )
    s_i48_sub.add(Or(sub_v_flag, sub_fits_i48 != exact_sub_fits_i48))
    assert_unsat("i48_sub_overflow_guard_and_bigint_boundary", s_i48_sub)


def prove_arr_slot_disjoint_aliasing_guard() -> None:
    """Verify `FloatForLoop::run` `seen_aids` duplicate check guarantees pairwise disjoint `ArrSlot`s."""
    aids = [BitVec(f"aid_{i}", 32) for i in range(MAX_ARRAY_SLOTS)]
    n = BitVec("n", 32)

    # Guard condition from `src/jit.rs:350-355`: for each active slot `k < n`,
    # `aids[k]` is not contained in `aids[0..k]`.
    guard_clauses = [ULE(n, BitVecVal(MAX_ARRAY_SLOTS, 32))]
    for k in range(MAX_ARRAY_SLOTS):
        for prev in range(k):
            guard_clauses.append(Or(ULE(n, BitVecVal(k, 32)), aids[k] != aids[prev]))

    # Negation of pairwise disjointness: exists active pair (i < j < n) with aids[i] == aids[j].
    aliasing_pairs = []
    for i in range(MAX_ARRAY_SLOTS):
        for j in range(i + 1, MAX_ARRAY_SLOTS):
            aliasing_pairs.append(And(UGT(n, BitVecVal(j, 32)), aids[i] == aids[j]))

    s = Solver()
    s.add(*guard_clauses)
    s.add(Or(*aliasing_pairs))
    assert_unsat("arr_slot_disjoint_aliasing_guard", s)


def main() -> int:
    prove_ldst_imm_bijection()
    prove_bitmask_imm_encoding()
    prove_i48_add_sub_overflow_deopt_soundness()
    prove_arr_slot_disjoint_aliasing_guard()
    print("All Z3 ARM64 JIT translation-validation obligations proved (UNSAT).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
