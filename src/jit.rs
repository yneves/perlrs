//! Native AArch64 macOS Micro-JIT for hot counted integer loops (`Op::ForIntStep`)
//! and hot floating-point `while` loops (`Op::Jump` back-edges).
//!
//! Zero external dependencies — emits ARM64 machine code directly into a `MAP_JIT`
//! mmap page and invalidates the instruction cache via `sys_icache_invalidate`.
//! - Integer loop JIT: 64-bit integer arithmetic (`Add`, `Sub`, `Mul`, `AddImm`, `Inc`, `Dec`),
//!   bitwise/shift ops (`BitAnd`, `BitOr`, `BitXor`, `Shr`, `Shl`), internal branches, and up to
//!   17 live/temp registers (ABI-safe, never touching platform-reserved `x18`).
//! - Float `while` loop JIT: IEEE-754 `f64` arithmetic (`FADD`, `FSUB`, `FMUL`, `FDIV`, `FNEG`),
//!   exact IEEE-754 `FCMP` comparisons & branches, up to 22 caller-saved FP registers (`d16..=d31`
//!   + `d1..=d6`, zero stack saves!).
//! Any overflow, div-by-zero, or non-numeric value cleanly returns a deopt status so the VM
//! resumes at the exact `ip` with zero loss of Perl semantics.

use crate::bytecode::Op;
use crate::gc::Heap;
use crate::value::Value;

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
mod imp {
    use super::*;
    use crate::bytecode::{BuiltinId, Context};
    use crate::gc::{GcId, HeapObj};
    use crate::value::{CANON_NAN, INT48_MAX, INT48_MIN};
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const PROT_EXEC: i32 = 4;
    const MAP_PRIVATE: i32 = 0x0002;
    const MAP_ANON: i32 = 0x1000;
    const MAP_JIT: i32 = 0x0800;
    const MAP_FAILED: *mut c_void = !0usize as *mut c_void;
    const PAGE_SIZE: usize = 16384;
    const MAX_JIT_PAGES: usize = 64;
    static JIT_PAGES_ALLOCATED: AtomicUsize = AtomicUsize::new(0);

    /// RAII guard for `pthread_jit_write_protect_np` ensuring W^X execute protection
    /// is unconditionally restored on drop, including across unwinds.
    struct JitWriteGuard;

    impl JitWriteGuard {
        #[inline]
        unsafe fn unlock() -> Self {
            pthread_jit_write_protect_np(0);
            Self
        }
    }

    impl Drop for JitWriteGuard {
        #[inline]
        fn drop(&mut self) {
            unsafe {
                pthread_jit_write_protect_np(1);
            }
        }
    }

    #[inline]
    fn unmap_jit_page(mem: *mut c_void, size: usize) {
        if !mem.is_null() && mem != MAP_FAILED {
            unsafe {
                munmap(mem, size);
            }
            JIT_PAGES_ALLOCATED.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Physical GP register pool: caller-saved `x9..=x15` (7) + callee-saved `x19..=x28` (10) = 17.
    /// Platform-reserved `x18` on macOS ARM64 is intentionally excluded.
    const PHYS_POOL: [u32; 17] = [
        9, 10, 11, 12, 13, 14, 15,
        19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
    ];
    const MAX_JIT_REGS: usize = PHYS_POOL.len();

    /// Physical FP register pool: ALL caller-saved (`d16..=d31` + `d1..=d6` = 22 regs, zero stack saves!).
    /// `d0` is scratch, `d7` holds constant `1.0`.
    const FP_POOL: [u32; 22] = [
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
        1, 2, 3, 4, 5, 6,
    ];
    const MAX_FP_REGS: usize = FP_POOL.len();

    extern "C" {
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        fn pthread_jit_write_protect_np(enabled: i32);
        fn sys_icache_invalidate(start: *mut c_void, len: usize);
    }

    const MAX_ARRAY_SLOTS: usize = 8;

    #[repr(C)]
    #[derive(Copy, Clone)]
    pub struct ArrSlot {
        ptr: *mut u64,
        len: usize,
    }

    pub type LoopFn =
        unsafe extern "C" fn(regs: *const u64, consts: *const u64, out_i64: *mut i64) -> i64;
    pub type FloatLoopFn =
        unsafe extern "C" fn(in_f64: *const f64, consts_f64: *const f64, out_f64: *mut f64, out_undef: *mut u64) -> i64;
    pub type FloatForFn = unsafe extern "C" fn(
        in_f64: *const f64,
        consts_f64: *const f64,
        out_f64: *mut f64,
        out_undef: *mut u64,
        arr_table: *const ArrSlot,
    ) -> i64;

    pub enum CompiledLoop {
        IntFor(IntLoop),
        FloatWhile(FloatWhileLoop),
        FloatFor(FloatForLoop),
    }

    pub struct IntLoop {
        mem: *mut c_void,
        size: usize,
        func: LoopFn,
        regs_used: Vec<u16>,
        live_in_mask: u32,
        min_regs_len: usize,
        min_consts_len: usize,
    }

    pub struct FloatWhileLoop {
        mem: *mut c_void,
        size: usize,
        func: FloatLoopFn,
        regs_used: Vec<u16>,
        live_in_mask: u32,
        min_regs_len: usize,
        consts_f64: Vec<f64>,
        has_float_const: bool,
    }

    pub struct FloatForLoop {
        mem: *mut c_void,
        size: usize,
        func: FloatForFn,
        regs_used: Vec<u16>,
        live_in_mask: u32,
        min_regs_len: usize,
        consts_f64: Vec<f64>,
        arr_regs: Vec<(u16, bool)>, // (reg, is_written)
    }

    impl Drop for FloatForLoop {
        fn drop(&mut self) {
            unmap_jit_page(self.mem, self.size);
        }
    }

    impl Drop for IntLoop {
        fn drop(&mut self) {
            unmap_jit_page(self.mem, self.size);
        }
    }

    impl Drop for FloatWhileLoop {
        fn drop(&mut self) {
            unmap_jit_page(self.mem, self.size);
        }
    }

    #[inline(always)]
    fn val_as_f64_fast(v: Value) -> Option<f64> {
        if let Some(f) = v.as_float() {
            Some(f)
        } else if let Some(i) = v.as_inline_int() {
            Some(i as f64)
        } else {
            None
        }
    }

    #[inline(always)]
    fn f64_to_val_fast(n: f64) -> Value {
        if n.is_finite() && n.fract() == 0.0 && n >= INT48_MIN as f64 && n <= INT48_MAX as f64 {
            Value::from_i48_unchecked(n as i64)
        } else {
            Value::from_f64(n)
        }
    }

    impl CompiledLoop {
        #[inline]
        fn is_releasable_leaf_heap(v: Value, heap: &Heap) -> bool {
            let Some(id) = v.as_heap() else {
                return true;
            };
            heap.blessed(id).is_none()
                && matches!(heap.get(id), Some(HeapObj::BigInt(_) | HeapObj::Str(_)))
        }

        #[inline]
        pub fn run(
            &self,
            regs: &mut [Value],
            consts: &[Value],
            heap: &mut Heap,
            allow_arrays: bool,
        ) -> bool {
            match self {
                CompiledLoop::IntFor(il) => il.run(regs, consts, heap),
                CompiledLoop::FloatWhile(fl) => fl.run(regs, heap),
                CompiledLoop::FloatFor(ff) => {
                    if !allow_arrays {
                        return false;
                    }
                    ff.run(regs, heap)
                }
            }
        }
    }

    impl IntLoop {
        #[inline]
        fn run(&self, regs: &mut [Value], consts: &[Value], heap: &mut Heap) -> bool {
            if regs.len() < self.min_regs_len || consts.len() < self.min_consts_len {
                return false;
            }
            for (i, &r) in self.regs_used.iter().enumerate() {
                let v = regs[r as usize];
                if (self.live_in_mask & (1u32 << i)) != 0 {
                    if !v.is_inline_int() {
                        return false;
                    }
                } else if !CompiledLoop::is_releasable_leaf_heap(v, heap) {
                    return false;
                }
            }
            let mut out = [0i64; MAX_JIT_REGS + 2];
            let rc = unsafe {
                (self.func)(
                    regs.as_ptr() as *const u64,
                    consts.as_ptr() as *const u64,
                    out.as_mut_ptr(),
                )
            };
            if rc == 0 {
                let undef_mask = out[MAX_JIT_REGS] as u32;
                let written_mask = out[MAX_JIT_REGS + 1] as u32;
                for (i, &r) in self.regs_used.iter().enumerate() {
                    if (written_mask & (1u32 << i)) == 0 {
                        continue;
                    }
                    let old = regs[r as usize];
                    if old.is_heap() {
                        heap.release(old);
                    }
                    if (undef_mask & (1u32 << i)) != 0 {
                        regs[r as usize] = Value::UNDEF;
                    } else {
                        regs[r as usize] = Value::from_i64(out[i], heap);
                    }
                }
                true
            } else {
                false
            }
        }
    }

    impl FloatWhileLoop {
        #[inline]
        fn run(&self, regs: &mut [Value], heap: &mut Heap) -> bool {
            if regs.len() < self.min_regs_len {
                return false;
            }
            let mut in_f = [0.0f64; MAX_FP_REGS];
            let mut any_float = self.has_float_const;
            for (i, &r) in self.regs_used.iter().enumerate() {
                let v = regs[r as usize];
                if (self.live_in_mask & (1u32 << i)) != 0 {
                    let Some(f) = val_as_f64_fast(v) else {
                        return false;
                    };
                    if v.is_float() {
                        any_float = true;
                    }
                    in_f[i] = f;
                } else if !CompiledLoop::is_releasable_leaf_heap(v, heap) {
                    return false;
                }
            }
            if !any_float {
                return false;
            }
            let mut out_f = [0.0f64; MAX_FP_REGS];
            let mut out_masks = [0u64; 2];
            let rc = unsafe {
                (self.func)(
                    in_f.as_ptr(),
                    self.consts_f64.as_ptr(),
                    out_f.as_mut_ptr(),
                    out_masks.as_mut_ptr(),
                )
            };
            if rc == 0 {
                let undef_mask = (out_masks[0] & 0xFFFF_FFFF) as u32;
                let false_mask = (out_masks[0] >> 32) as u32;
                let written_mask = out_masks[1] as u32;
                for (i, &r) in self.regs_used.iter().enumerate() {
                    if (written_mask & (1u32 << i)) == 0 {
                        continue;
                    }
                    let old = regs[r as usize];
                    if old.is_heap() {
                        heap.release(old);
                    }
                    if (undef_mask & (1u32 << i)) != 0 {
                        regs[r as usize] = Value::UNDEF;
                    } else if (false_mask & (1u32 << i)) != 0 {
                        regs[r as usize] = Value::FALSE;
                    } else {
                        regs[r as usize] = f64_to_val_fast(out_f[i]);
                    }
                }
                true
            } else {
                false
            }
        }
    }

    impl FloatForLoop {
        #[inline]
        fn run(&self, regs: &mut [Value], heap: &mut Heap) -> bool {
            if regs.len() < self.min_regs_len {
                return false;
            }
            let mut in_f = [0.0f64; MAX_FP_REGS];
            for (i, &r) in self.regs_used.iter().enumerate() {
                let v = regs[r as usize];
                if (self.live_in_mask & (1u32 << i)) != 0 {
                    let Some(f) = val_as_f64_fast(v) else {
                        return false;
                    };
                    in_f[i] = f;
                } else if !CompiledLoop::is_releasable_leaf_heap(v, heap) {
                    return false;
                }
            }
            if self.arr_regs.len() > MAX_ARRAY_SLOTS {
                return false;
            }
            let mut arr_table = [ArrSlot {
                ptr: std::ptr::null_mut(),
                len: 0,
            }; MAX_ARRAY_SLOTS];
            let mut seen_aids = [GcId(0); MAX_ARRAY_SLOTS];
            let mut seen_len = 0usize;
            for (ai, &(areg, is_written)) in self.arr_regs.iter().enumerate() {
                let av = regs[areg as usize];
                let Some(aid) = av.as_ref_target(heap).or_else(|| av.as_heap()) else {
                    return false;
                };
                if seen_aids[..seen_len].contains(&aid) {
                    return false;
                }
                seen_aids[seen_len] = aid;
                seen_len += 1;
                let Some(HeapObj::Array(vec)) = heap.get_mut(aid) else {
                    return false;
                };
                if is_written && vec.iter().any(|v| v.is_heap()) {
                    return false;
                }
                arr_table[ai] = ArrSlot {
                    ptr: vec.as_mut_ptr() as *mut u64,
                    len: vec.len(),
                };
            }
            let mut out_f = [0.0f64; MAX_FP_REGS];
            let mut out_masks = [0u64; 2];
            let rc = unsafe {
                (self.func)(
                    in_f.as_ptr(),
                    self.consts_f64.as_ptr(),
                    out_f.as_mut_ptr(),
                    out_masks.as_mut_ptr(),
                    arr_table.as_ptr(),
                )
            };
            if rc == 0 || rc == 2 {
                // Commit every register actually written before loop exit (rc==0) or before
                // the failing iteration's loop_head checkpoint (rc==2), leaving unwritten
                // outer variables (including SmallStrs) completely untouched.
                let undef_mask = (out_masks[0] & 0xFFFF_FFFF) as u32;
                let false_mask = (out_masks[0] >> 32) as u32;
                let written_mask = out_masks[1] as u32;
                for (i, &r) in self.regs_used.iter().enumerate() {
                    if (written_mask & (1u32 << i)) == 0 {
                        continue;
                    }
                    let old = regs[r as usize];
                    if old.is_heap() {
                        heap.release(old);
                    }
                    if (undef_mask & (1u32 << i)) != 0 {
                        regs[r as usize] = Value::UNDEF;
                    } else if (false_mask & (1u32 << i)) != 0 {
                        regs[r as usize] = Value::FALSE;
                    } else {
                        regs[r as usize] = f64_to_val_fast(out_f[i]);
                    }
                }
                rc == 0
            } else {
                false
            }
        }
    }

    // --- ARM64 GP encoding helpers ---
    #[inline]
    fn stp_pre_sp(rt1: u32, rt2: u32) -> u32 {
        0xA9BF_03E0 | (rt2 << 10) | rt1
    }
    #[inline]
    fn ldp_post_sp(rt1: u32, rt2: u32) -> u32 {
        0xA8C1_03E0 | (rt2 << 10) | rt1
    }
    #[inline]
    fn ldr_x_imm(rt: u32, rn: u32, byte_off: u32) -> Option<u32> {
        if (byte_off & 7) != 0 {
            return None;
        }
        let imm12 = byte_off >> 3;
        if imm12 > 0xFFF {
            return None;
        }
        Some(0xF940_0000 | (imm12 << 10) | (rn << 5) | rt)
    }
    #[inline]
    fn str_x_imm(rt: u32, rn: u32, byte_off: u32) -> Option<u32> {
        if (byte_off & 7) != 0 {
            return None;
        }
        let imm12 = byte_off >> 3;
        if imm12 > 0xFFF {
            return None;
        }
        Some(0xF900_0000 | (imm12 << 10) | (rn << 5) | rt)
    }
    #[inline]
    fn movz_x(rd: u32, imm16: u16, shift: u32) -> u32 {
        let hw = shift / 16;
        0xD280_0000 | (hw << 21) | ((imm16 as u32) << 5) | rd
    }
    #[inline]
    fn movk_x(rd: u32, imm16: u16, shift: u32) -> u32 {
        let hw = shift / 16;
        0xF280_0000 | (hw << 21) | ((imm16 as u32) << 5) | rd
    }
    #[inline]
    fn emit_mov_imm64(code: &mut Vec<u32>, rd: u32, val: u64) {
        code.push(movz_x(rd, (val & 0xFFFF) as u16, 0));
        let h1 = ((val >> 16) & 0xFFFF) as u16;
        let h2 = ((val >> 32) & 0xFFFF) as u16;
        let h3 = ((val >> 48) & 0xFFFF) as u16;
        if h1 != 0 {
            code.push(movk_x(rd, h1, 16));
        }
        if h2 != 0 {
            code.push(movk_x(rd, h2, 32));
        }
        if h3 != 0 {
            code.push(movk_x(rd, h3, 48));
        }
    }
    #[inline]
    fn sbfx_48(rd: u32, rn: u32) -> u32 {
        0x9340_BC00 | (rn << 5) | rd
    }
    #[inline]
    fn asr_x_63(rd: u32, rn: u32) -> u32 {
        0x9340_FC00 | (63 << 16) | (rn << 5) | rd
    }
    #[inline]
    fn lsr_x(rd: u32, rn: u32, shift: u32) -> u32 {
        0xD340_FC00 | (shift << 16) | (rn << 5) | rd
    }
    #[inline]
    fn adds_x(rd: u32, rn: u32, rm: u32) -> u32 {
        0xAB00_0000 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn subs_x(rd: u32, rn: u32, rm: u32) -> u32 {
        0xEB00_0000 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn mul_x(rd: u32, rn: u32, rm: u32) -> u32 {
        0x9B00_7C00 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn smulh_x(rd: u32, rn: u32, rm: u32) -> u32 {
        0x9B40_7C00 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn adds_x_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
        0xB100_0000 | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd
    }
    #[inline]
    fn subs_x_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
        0xF100_0000 | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd
    }
    #[inline]
    fn and_x(rd: u32, rn: u32, rm: u32) -> u32 {
        0x8A00_0000 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn bic_x(rd: u32, rn: u32, rm: u32) -> u32 {
        0x8A20_0000 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn orr_x(rd: u32, rn: u32, rm: u32) -> u32 {
        0xAA00_0000 | (rm << 16) | (rn << 5) | rd
    }
    /// `ORR Xd, Xn, #(1 << bit)` for `bit in 0..64` (1-cycle 64-bit logical immediate).
    #[inline]
    fn orr_x_bit(rd: u32, rn: u32, bit: u32) -> Option<u32> {
        if bit >= 64 {
            return None;
        }
        let immr = (64 - bit) & 63;
        Some(0xB240_0000 | (immr << 16) | (rn << 5) | rd)
    }
    /// `AND Xd, Xn, #~(1 << bit)` for `bit in 0..64` (1-cycle 64-bit logical immediate).
    #[inline]
    fn and_x_not_bit(rd: u32, rn: u32, bit: u32) -> Option<u32> {
        if bit >= 64 {
            return None;
        }
        let immr = (63 - bit) & 63;
        Some(0x9240_F800 | (immr << 16) | (rn << 5) | rd)
    }
    /// `ORR Xd, Xn, Xm, LSL #shift` for `shift in 0..64`.
    #[inline]
    fn orr_x_lsl(rd: u32, rn: u32, rm: u32, shift: u32) -> Option<u32> {
        if shift >= 64 {
            return None;
        }
        Some(0xAA00_0000 | (rm << 16) | (shift << 10) | (rn << 5) | rd)
    }
    #[inline]
    fn eor_x(rd: u32, rn: u32, rm: u32) -> u32 {
        0xCA00_0000 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn asrv_x(rd: u32, rn: u32, rm: u32) -> u32 {
        0x9AC0_2800 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn lslv_x(rd: u32, rn: u32, rm: u32) -> u32 {
        0x9AC0_2000 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn cmp_x(rn: u32, rm: u32) -> u32 {
        0xEB00_001F | (rm << 16) | (rn << 5)
    }
    #[inline]
    fn cset_x(rd: u32, cond: u32) -> u32 {
        // CSINC Xd, XZR, XZR, invert(cond)
        0x9A9F_07E0 | (((cond ^ 1) & 0xF) << 12) | rd
    }
    #[inline]
    fn b_uncond(offset_insns: i32) -> u32 {
        let imm26 = (offset_insns as u32) & 0x03FF_FFFF;
        0x1400_0000 | imm26
    }
    #[inline]
    fn b_cond(cond: u32, offset_insns: i32) -> u32 {
        let imm19 = (offset_insns as u32) & 0x7_FFFF;
        0x5400_0000 | (imm19 << 5) | cond
    }
    #[inline]
    fn ret() -> u32 {
        0xD65F_03C0
    }

    // --- ARM64 FP (f64) encoding helpers ---
    #[inline]
    fn ldr_d_imm(rt: u32, rn: u32, byte_off: u32) -> Option<u32> {
        if (byte_off & 7) != 0 {
            return None;
        }
        let imm12 = byte_off >> 3;
        if imm12 > 0xFFF {
            return None;
        }
        Some(0xFD40_0000 | (imm12 << 10) | (rn << 5) | rt)
    }
    #[inline]
    fn str_d_imm(rt: u32, rn: u32, byte_off: u32) -> Option<u32> {
        if (byte_off & 7) != 0 {
            return None;
        }
        let imm12 = byte_off >> 3;
        if imm12 > 0xFFF {
            return None;
        }
        Some(0xFD00_0000 | (imm12 << 10) | (rn << 5) | rt)
    }
    #[inline]
    fn fmov_d_one(rd: u32) -> u32 {
        // FMOV Dd, #1.0 (imm8 = 0x70)
        0x1E6E_1000 | rd
    }
    #[inline]
    fn fmov_d_reg(rd: u32, rn: u32) -> u32 {
        0x1E60_4000 | (rn << 5) | rd
    }
    #[inline]
    fn fmov_d_from_x(rd: u32, rn: u32) -> u32 {
        0x9E67_0000 | (rn << 5) | rd
    }
    #[inline]
    fn scvtf_d_x(rd: u32, rn: u32) -> u32 {
        0x9E62_0000 | (rn << 5) | rd
    }
    #[inline]
    fn fneg_d(rd: u32, rn: u32) -> u32 {
        0x1E61_4000 | (rn << 5) | rd
    }
    #[inline]
    fn fadd_d(rd: u32, rn: u32, rm: u32) -> u32 {
        0x1E60_2800 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn fsub_d(rd: u32, rn: u32, rm: u32) -> u32 {
        0x1E60_3800 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn fmul_d(rd: u32, rn: u32, rm: u32) -> u32 {
        0x1E60_0800 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn fdiv_d(rd: u32, rn: u32, rm: u32) -> u32 {
        0x1E60_1800 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn fcmp_d(rn: u32, rm: u32) -> u32 {
        0x1E60_2000 | (rm << 16) | (rn << 5)
    }
    #[inline]
    fn fmov_x_from_d(rd: u32, rn: u32) -> u32 {
        0x9E66_0000 | (rn << 5) | rd
    }
    #[inline]
    fn fcvtzs_x_d(rd: u32, rn: u32) -> u32 {
        0x9E78_0000 | (rn << 5) | rd
    }
    #[inline]
    fn fsqrt_d(rd: u32, rn: u32) -> u32 {
        0x1E61_C000 | (rn << 5) | rd
    }
    #[inline]
    fn ldr_x_reg_lsl3(rt: u32, rn: u32, rm: u32) -> u32 {
        0xF860_7800 | (rm << 16) | (rn << 5) | rt
    }
    #[inline]
    fn str_x_reg_lsl3(rt: u32, rn: u32, rm: u32) -> u32 {
        0xF820_7800 | (rm << 16) | (rn << 5) | rt
    }
    #[inline]
    fn ubfx_x(rd: u32, rn: u32, lsb: u32, width: u32) -> u32 {
        0xD340_0000 | (lsb << 16) | ((lsb + width - 1) << 10) | (rn << 5) | rd
    }
    #[inline]
    fn cmp_x_imm(rn: u32, imm12: u32) -> u32 {
        0xF100_001F | ((imm12 & 0xFFF) << 10) | (rn << 5)
    }
    #[inline]
    fn fcmp_d_zero(rn: u32) -> u32 {
        0x1E60_2008 | (rn << 5)
    }

    const COND_EQ: u32 = 0x0;
    const COND_NE: u32 = 0x1;
    const COND_HS: u32 = 0x2; // unsigned >=
    const COND_MI: u32 = 0x4; // FP <
    const COND_PL: u32 = 0x5; // FP >= or NaN (not <)
    const COND_VS: u32 = 0x6;
    const COND_VC: u32 = 0x7; // not NaN / not overflow
    const COND_HI: u32 = 0x8; // FP > or NaN (not <=)
    const COND_LS: u32 = 0x9; // FP <=
    const COND_GE: u32 = 0xA;
    const COND_LT: u32 = 0xB;
    const COND_GT: u32 = 0xC;
    const COND_LE: u32 = 0xD;
    const TAG_INT_SHIFTED: u16 = 0x7FFD;

    fn emit_mmap_exec(code: &[u32]) -> Option<*mut c_void> {
        let byte_len = code.len() * 4;
        if byte_len > PAGE_SIZE {
            return None;
        }
        if JIT_PAGES_ALLOCATED
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < MAX_JIT_PAGES).then_some(cur + 1)
            })
            .is_err()
        {
            return None;
        }
        let mem = unsafe {
            mmap(
                std::ptr::null_mut(),
                PAGE_SIZE,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANON | MAP_JIT,
                -1,
                0,
            )
        };
        if mem.is_null() || mem == MAP_FAILED {
            JIT_PAGES_ALLOCATED.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        unsafe {
            {
                let _guard = JitWriteGuard::unlock();
                std::ptr::copy_nonoverlapping(code.as_ptr() as *const u8, mem as *mut u8, byte_len);
            }
            sys_icache_invalidate(mem, byte_len);
        }
        Some(mem)
    }

    /// Try to JIT-compile a pure-integer counted loop `[body_start..=back_edge_ip]`
    /// ending in `Op::ForIntStep`.
    #[cold]
    #[inline(never)]
    pub fn try_compile_for_loop(ops: &[Op], body_start: usize, back_edge_ip: usize) -> Option<CompiledLoop> {
        try_compile_for_loop_with_consts(ops, body_start, back_edge_ip, None)
    }

    #[cold]
    #[inline(never)]
    pub fn try_compile_for_loop_with_consts(
        ops: &[Op],
        body_start: usize,
        back_edge_ip: usize,
        consts: Option<&[Value]>,
    ) -> Option<CompiledLoop> {
        let Op::ForIntStep { idx, limit, step, inclusive, loop_target } = ops[back_edge_ip] else {
            return None;
        };
        if loop_target as usize != body_start || body_start >= back_edge_ip {
            return None;
        }
        if step == 0 || (step as i64).unsigned_abs() >= 4096 {
            return None;
        }
        let body = &ops[body_start..back_edge_ip];
        if body.len() > 128 {
            return None;
        }

        let mut regs_used: Vec<u16> = Vec::new();
        let mut min_regs_len: usize = 0;
        let mut min_consts_len: usize = 0;
        let mut has_clears = false;
        let mut cleared_mask: u32 = 0;

        let n_ops = body.len();
        let mut op_use = vec![0u32; n_ops];
        let mut op_def = vec![0u32; n_ops];
        let mut op_succs: Vec<(Option<usize>, Option<usize>)> = Vec::with_capacity(n_ops);

        {
            let mut add_reg = |r: u16| -> Option<usize> {
                if r >= 4096 {
                    return None;
                }
                min_regs_len = min_regs_len.max(r as usize + 1);
                if let Some(pos) = regs_used.iter().position(|&x| x == r) {
                    return Some(pos);
                }
                if regs_used.len() >= MAX_JIT_REGS {
                    return None;
                }
                let pos = regs_used.len();
                regs_used.push(r);
                Some(pos)
            };
            add_reg(idx)?;
            add_reg(limit)?;

            for (bi, &op) in body.iter().enumerate() {
                match op {
                    Op::Add { dst, a, b }
                    | Op::AddNoWarnLhs { dst, a, b }
                    | Op::Sub { dst, a, b }
                    | Op::Mul { dst, a, b }
                    | Op::BitAnd { dst, a, b }
                    | Op::BitOr { dst, a, b }
                    | Op::BitXor { dst, a, b }
                    | Op::Shr { dst, a, b }
                    | Op::Shl { dst, a, b } => {
                        let pa = add_reg(a)?;
                        let pb = add_reg(b)?;
                        let pd = add_reg(dst)?;
                        op_use[bi] |= (1u32 << pa) | (1u32 << pb);
                        op_def[bi] |= 1u32 << pd;
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::AddImm { dst, src, .. } | Op::Move { dst, src } => {
                        let ps = add_reg(src)?;
                        let pd = add_reg(dst)?;
                        op_use[bi] |= 1u32 << ps;
                        op_def[bi] |= 1u32 << pd;
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::Inc { reg } | Op::Dec { reg } => {
                        let pr = add_reg(reg)?;
                        op_use[bi] |= 1u32 << pr;
                        op_def[bi] |= 1u32 << pr;
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::LoadConst { dst, idx: cidx } => {
                        if cidx >= 4096 {
                            return None;
                        }
                        min_consts_len = min_consts_len.max(cidx as usize + 1);
                        let pd = add_reg(dst)?;
                        op_def[bi] |= 1u32 << pd;
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::Jump { target } => {
                        let t = target as usize;
                        if t < body_start || t > back_edge_ip {
                            return None;
                        }
                        op_succs.push((Some(t - body_start), None));
                    }
                    Op::JumpUnlessNumCmp { a, b, target, .. } => {
                        let t = target as usize;
                        if t < body_start || t > back_edge_ip {
                            return None;
                        }
                        let pa = add_reg(a)?;
                        let pb = add_reg(b)?;
                        op_use[bi] |= (1u32 << pa) | (1u32 << pb);
                        op_succs.push((Some(bi + 1), Some(t - body_start)));
                    }
                    Op::ClearReg { reg } => {
                        let pr = add_reg(reg)?;
                        op_def[bi] |= 1u32 << pr;
                        has_clears = true;
                        cleared_mask |= 1u32 << pr;
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::ClearRegsKeepStr { start, count } => {
                        for r in start..start.saturating_add(count) {
                            let pr = add_reg(r)?;
                            op_def[bi] |= 1u32 << pr;
                            cleared_mask |= 1u32 << pr;
                        }
                        has_clears = true;
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::Nop => {
                        op_succs.push((Some(bi + 1), None));
                    }
                    _ => return None,
                }
            }
        }

        let mut live_in = vec![0u32; n_ops + 1];
        live_in[n_ops] = (1u32 << 0) | (1u32 << 1);
        loop {
            let mut changed = false;
            let back_in = (1u32 << 0) | (1u32 << 1) | live_in[0];
            if back_in != live_in[n_ops] {
                live_in[n_ops] = back_in;
                changed = true;
            }
            for bi in (0..n_ops).rev() {
                let mut out = 0u32;
                if let Some(s1) = op_succs[bi].0 {
                    out |= live_in[s1];
                }
                if let Some(s2) = op_succs[bi].1 {
                    out |= live_in[s2];
                }
                let lin = op_use[bi] | (out & !op_def[bi]);
                if lin != live_in[bi] {
                    live_in[bi] = lin;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        // Propagate `cleared_mask` through `Op::Move` so undef tracking stays exact for any register
        // that could ever receive an undef value from a cleared register.
        if cleared_mask != 0 {
            loop {
                let prev = cleared_mask;
                for &op in body {
                    if let Op::Move { dst, src } = op {
                        let ps = regs_used.iter().position(|&x| x == src).unwrap();
                        if (cleared_mask & (1u32 << ps)) != 0 {
                            let pd = regs_used.iter().position(|&x| x == dst).unwrap();
                            cleared_mask |= 1u32 << pd;
                        }
                    }
                }
                if cleared_mask == prev {
                    break;
                }
            }
        }
        let live_in_mask = live_in[0] | (1u32 << 0) | (1u32 << 1);

        // Identify single-op conditional Inc/Dec diamonds (`JumpUnlessNumCmp` -> `Inc|Dec` [-> no-op `Jump`])
        // that can be lowered branchlessly via `cmp + cset + adds/subs` to avoid PRNG/data branch mispredicts.
        let mut jump_target_counts = vec![0u32; n_ops + 1];
        for &op in body {
            match op {
                Op::Jump { target } | Op::JumpUnlessNumCmp { target, .. } => {
                    jump_target_counts[target as usize - body_start] += 1;
                }
                _ => {}
            }
        }
        let mut skip_op = vec![false; n_ops];
        let mut fused_cond_step: Vec<Option<(u8, u16, u16, u16, bool)>> = vec![None; n_ops];
        for bi in 0..n_ops {
            if let Op::JumpUnlessNumCmp { cmp, a, b, target } = body[bi] {
                let rel_t = target as usize - body_start;
                if bi + 1 < n_ops && jump_target_counts[bi + 1] == 0 {
                    let step_info = match body[bi + 1] {
                        Op::Inc { reg } => Some((reg, true)),
                        Op::Dec { reg } => Some((reg, false)),
                        _ => None,
                    };
                    if let Some((reg, is_inc)) = step_info {
                        let rpos = regs_used.iter().position(|&x| x == reg).unwrap();
                        let safe_reg = (cleared_mask & (1u32 << rpos)) == 0
                            && (live_in_mask & (1u32 << rpos)) != 0;
                        if safe_reg {
                            if rel_t == bi + 2 {
                                fused_cond_step[bi] = Some((cmp, a, b, reg, is_inc));
                                skip_op[bi + 1] = true;
                            } else if rel_t == bi + 3
                                && bi + 2 < n_ops
                                && jump_target_counts[bi + 2] == 0
                                && matches!(body[bi + 2], Op::Jump { target: jt } if jt == target)
                            {
                                fused_cond_step[bi] = Some((cmp, a, b, reg, is_inc));
                                skip_op[bi + 1] = true;
                                skip_op[bi + 2] = true;
                            }
                        }
                    }
                }
            }
        }
        let has_branch = body.iter().enumerate().any(|(bi, op)| {
            !skip_op[bi]
                && fused_cond_step[bi].is_none()
                && matches!(op, Op::Jump { .. } | Op::JumpUnlessNumCmp { .. })
        });
        let static_written_mask: u32 =
            (1u32 << 0) | op_def.iter().copied().fold(0u32, |a, b| a | b);

        let pos_of = |r: u16| -> usize {
            regs_used.iter().position(|&x| x == r).unwrap()
        };
        let phys_of = |r: u16| -> u32 { PHYS_POOL[pos_of(r)] };
        let p_idx = phys_of(idx);
        let p_limit = phys_of(limit);

        let num_callee_saved = regs_used.len().saturating_sub(7);
        let num_saved_pairs = (num_callee_saved + 1) / 2;

        let mut code: Vec<u32> = Vec::with_capacity(256);
        for pair in 0..num_saved_pairs {
            let r1 = 19 + (pair as u32) * 2;
            code.push(stp_pre_sp(r1, r1 + 1));
        }

        code.push(movz_x(5, TAG_INT_SHIFTED, 0));
        code.push(movz_x(6, 0, 0)); // x6 = undef_mask
        if has_branch {
            code.push(movz_x(7, 0, 0)); // x7 = written_mask
        }

        let mut deopt_ne_jumps: Vec<usize> = Vec::new();
        let mut deopt_vs_jumps: Vec<usize> = Vec::new();

        for (i, &r) in regs_used.iter().enumerate() {
            let phys = PHYS_POOL[i];
            if (live_in_mask & (1u32 << i)) != 0 {
                code.push(ldr_x_imm(phys, 0, (r as u32) * 8)?);
                code.push(lsr_x(3, phys, 48));
                code.push(cmp_x(3, 5));
                deopt_ne_jumps.push(code.len());
                code.push(0);
                code.push(sbfx_48(phys, phys));
            } else {
                code.push(movz_x(phys, 0, 0));
            }
        }

        let loop_head = code.len();
        let mut op_pcs: Vec<usize> = vec![0; body.len() + 1];
        let mut branch_patches: Vec<(usize, Option<u32>, usize)> = Vec::new();

        let emit_mark_def = |code: &mut Vec<u32>, pos: usize, cleared_m: u32, track_wr: bool| -> Option<()> {
            if (cleared_m & (1u32 << pos)) != 0 {
                code.push(and_x_not_bit(6, 6, pos as u32)?);
            }
            if track_wr {
                code.push(orr_x_bit(7, 7, pos as u32)?);
            }
            Some(())
        };

        for (bi, &op) in body.iter().enumerate() {
            op_pcs[bi] = code.len();
            if skip_op[bi] {
                continue;
            }
            if let Some((cmp, a, b, reg, is_inc)) = fused_cond_step[bi] {
                code.push(cmp_x(phys_of(a), phys_of(b)));
                let cond = match cmp {
                    0 => COND_LT,
                    1 => COND_LE,
                    2 => COND_GT,
                    3 => COND_GE,
                    4 => COND_EQ,
                    _ => COND_NE,
                };
                code.push(cset_x(3, cond));
                let pr = phys_of(reg);
                if is_inc {
                    code.push(adds_x(pr, pr, 3));
                } else {
                    code.push(subs_x(pr, pr, 3));
                }
                deopt_vs_jumps.push(code.len());
                code.push(0);
                emit_mark_def(&mut code, pos_of(reg), cleared_mask, has_branch)?;
                continue;
            }
            match op {
                Op::Add { dst, a, b } | Op::AddNoWarnLhs { dst, a, b } => {
                    code.push(adds_x(phys_of(dst), phys_of(a), phys_of(b)));
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                    emit_mark_def(&mut code, pos_of(dst), cleared_mask, has_branch)?;
                }
                Op::Sub { dst, a, b } => {
                    code.push(subs_x(phys_of(dst), phys_of(a), phys_of(b)));
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                    emit_mark_def(&mut code, pos_of(dst), cleared_mask, has_branch)?;
                }
                Op::Mul { dst, a, b } => {
                    let pd = phys_of(dst);
                    let pa = phys_of(a);
                    let pb = phys_of(b);
                    code.push(smulh_x(4, pa, pb));
                    code.push(mul_x(pd, pa, pb));
                    code.push(asr_x_63(3, pd));
                    code.push(cmp_x(3, 4));
                    deopt_ne_jumps.push(code.len());
                    code.push(0);
                    emit_mark_def(&mut code, pos_of(dst), cleared_mask, has_branch)?;
                }
                Op::BitAnd { dst, a, b } => {
                    code.push(and_x(phys_of(dst), phys_of(a), phys_of(b)));
                    emit_mark_def(&mut code, pos_of(dst), cleared_mask, has_branch)?;
                }
                Op::BitOr { dst, a, b } => {
                    code.push(orr_x(phys_of(dst), phys_of(a), phys_of(b)));
                    emit_mark_def(&mut code, pos_of(dst), cleared_mask, has_branch)?;
                }
                Op::BitXor { dst, a, b } => {
                    code.push(eor_x(phys_of(dst), phys_of(a), phys_of(b)));
                    emit_mark_def(&mut code, pos_of(dst), cleared_mask, has_branch)?;
                }
                Op::Shr { dst, a, b } => {
                    code.push(asrv_x(phys_of(dst), phys_of(a), phys_of(b)));
                    emit_mark_def(&mut code, pos_of(dst), cleared_mask, has_branch)?;
                }
                Op::Shl { dst, a, b } => {
                    code.push(lslv_x(phys_of(dst), phys_of(a), phys_of(b)));
                    emit_mark_def(&mut code, pos_of(dst), cleared_mask, has_branch)?;
                }
                Op::AddImm { dst, src, imm } => {
                    let pd = phys_of(dst);
                    let ps = phys_of(src);
                    let neg = -(imm as i32);
                    if imm >= 0 && (imm as u32) < 4096 {
                        code.push(adds_x_imm(pd, ps, imm as u32));
                    } else if imm < 0 && (neg as u32) < 4096 {
                        code.push(subs_x_imm(pd, ps, neg as u32));
                    } else {
                        emit_mov_imm64(&mut code, 3, imm as i64 as u64);
                        code.push(adds_x(pd, ps, 3));
                    }
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                    emit_mark_def(&mut code, pos_of(dst), cleared_mask, has_branch)?;
                }
                Op::Move { dst, src } => {
                    let pd_pos = pos_of(dst);
                    let ps_pos = pos_of(src);
                    let pd = PHYS_POOL[pd_pos];
                    let ps = PHYS_POOL[ps_pos];
                    if pd != ps {
                        code.push(orr_x(pd, 31, ps));
                    }
                    if pd_pos != ps_pos && (cleared_mask & ((1u32 << pd_pos) | (1u32 << ps_pos))) != 0 {
                        code.push(and_x_not_bit(6, 6, pd_pos as u32)?);
                        if (cleared_mask & (1u32 << ps_pos)) != 0 {
                            code.push(ubfx_x(3, 6, ps_pos as u32, 1));
                            code.push(orr_x_lsl(6, 6, 3, pd_pos as u32)?);
                        }
                    }
                    if has_branch {
                        code.push(orr_x_bit(7, 7, pd_pos as u32)?);
                    }
                }
                Op::Inc { reg } => {
                    let pr = phys_of(reg);
                    code.push(adds_x_imm(pr, pr, 1));
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                    emit_mark_def(&mut code, pos_of(reg), cleared_mask, has_branch)?;
                }
                Op::Dec { reg } => {
                    let pr = phys_of(reg);
                    code.push(subs_x_imm(pr, pr, 1));
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                    emit_mark_def(&mut code, pos_of(reg), cleared_mask, has_branch)?;
                }
                Op::LoadConst { dst, idx: cidx } => {
                    let pd = phys_of(dst);
                    if let Some(imm_val) = consts
                        .and_then(|cs| cs.get(cidx as usize))
                        .and_then(|v| v.as_inline_int())
                    {
                        emit_mov_imm64(&mut code, pd, imm_val as u64);
                    } else {
                        code.push(ldr_x_imm(pd, 1, (cidx as u32) * 8)?);
                        code.push(lsr_x(3, pd, 48));
                        code.push(cmp_x(3, 5));
                        deopt_ne_jumps.push(code.len());
                        code.push(0);
                        code.push(sbfx_48(pd, pd));
                    }
                    emit_mark_def(&mut code, pos_of(dst), cleared_mask, has_branch)?;
                }
                Op::Jump { target } => {
                    branch_patches.push((code.len(), None, target as usize - body_start));
                    code.push(0);
                }
                Op::JumpUnlessNumCmp { cmp, a, b, target } => {
                    code.push(cmp_x(phys_of(a), phys_of(b)));
                    let inv_cond = match cmp {
                        0 => COND_GE,
                        1 => COND_GT,
                        2 => COND_LE,
                        3 => COND_LT,
                        4 => COND_NE,
                        _ => COND_EQ,
                    };
                    branch_patches.push((code.len(), Some(inv_cond), target as usize - body_start));
                    code.push(0);
                }
                Op::ClearReg { reg } => {
                    let p = pos_of(reg);
                    code.push(movz_x(PHYS_POOL[p], 0, 0));
                    code.push(orr_x_bit(6, 6, p as u32)?);
                    if has_branch {
                        code.push(orr_x_bit(7, 7, p as u32)?);
                    }
                }
                Op::ClearRegsKeepStr { start, count } => {
                    let mut mask = 0u64;
                    for r in start..start.saturating_add(count) {
                        let p = pos_of(r);
                        code.push(movz_x(PHYS_POOL[p], 0, 0));
                        mask |= 1u64 << p;
                    }
                    emit_mov_imm64(&mut code, 3, mask);
                    code.push(orr_x(6, 6, 3));
                    if has_branch {
                        code.push(orr_x(7, 7, 3));
                    }
                }
                Op::Nop => {}
                _ => return None,
            }
        }

        op_pcs[body.len()] = code.len();

        if step >= 0 {
            code.push(adds_x_imm(p_idx, p_idx, step as u32));
        } else {
            code.push(subs_x_imm(p_idx, p_idx, (-(step as i32)) as u32));
        }
        deopt_vs_jumps.push(code.len());
        code.push(0);
        if has_clears {
            code.push(and_x_not_bit(6, 6, 0)?); // idx is now a defined integer
        }
        if has_branch {
            code.push(orr_x_bit(7, 7, 0)?); // idx was updated
        }
        code.push(cmp_x(p_idx, p_limit));
        let back_cond = if step >= 0 {
            if inclusive { COND_LE } else { COND_LT }
        } else if inclusive {
            COND_GE
        } else {
            COND_GT
        };
        let back_off = loop_head as i32 - code.len() as i32;
        code.push(b_cond(back_cond, back_off));

        for i in 0..regs_used.len() {
            code.push(str_x_imm(PHYS_POOL[i], 2, (i as u32) * 8)?);
        }
        code.push(str_x_imm(6, 2, (MAX_JIT_REGS as u32) * 8)?);
        if !has_branch {
            emit_mov_imm64(&mut code, 7, static_written_mask as u64);
        }
        code.push(str_x_imm(7, 2, ((MAX_JIT_REGS + 1) as u32) * 8)?);
        for pair in (0..num_saved_pairs).rev() {
            let r1 = 19 + (pair as u32) * 2;
            code.push(ldp_post_sp(r1, r1 + 1));
        }
        code.push(movz_x(0, 0, 0));
        code.push(ret());

        let deopt_pc = code.len();
        for pair in (0..num_saved_pairs).rev() {
            let r1 = 19 + (pair as u32) * 2;
            code.push(ldp_post_sp(r1, r1 + 1));
        }
        code.push(movz_x(0, 1, 0));
        code.push(ret());

        for (src_pc, cond_opt, tgt_bi) in branch_patches {
            let off = op_pcs[tgt_bi] as i32 - src_pc as i32;
            code[src_pc] = match cond_opt {
                Some(c) => b_cond(c, off),
                None => b_uncond(off),
            };
        }
        for j in deopt_ne_jumps {
            code[j] = b_cond(COND_NE, deopt_pc as i32 - j as i32);
        }
        for j in deopt_vs_jumps {
            code[j] = b_cond(COND_VS, deopt_pc as i32 - j as i32);
        }

        let mem = emit_mmap_exec(&code)?;
        let func: LoopFn = unsafe { std::mem::transmute(mem) };
        Some(CompiledLoop::IntFor(IntLoop {
            mem,
            size: PAGE_SIZE,
            func,
            regs_used,
            live_in_mask,
            min_regs_len,
            min_consts_len,
        }))
    }

    /// Try to JIT-compile a hot numeric/float `while` loop `[loop_start..=back_edge_ip]`
    /// ending in `Op::Jump { target: loop_start }`.
    /// Exit targets must point strictly to `back_edge_ip + 1`.
    #[cold]
    #[inline(never)]
    pub fn try_compile_float_while_loop(
        ops: &[Op],
        loop_start: usize,
        back_edge_ip: usize,
        const_vals: &[Value],
    ) -> Option<CompiledLoop> {
        let Op::Jump { target } = ops[back_edge_ip] else {
            return None;
        };
        if target as usize != loop_start || loop_start >= back_edge_ip {
            return None;
        }
        let body = &ops[loop_start..=back_edge_ip];
        if body.len() > 128 {
            return None;
        }
        let exit_ip = back_edge_ip + 1;
        let n_ops = body.len(); // index n_ops == exit_ip!

        let mut regs_used: Vec<u16> = Vec::new();
        let mut min_regs_len: usize = 0;
        let mut has_float_const = false;
        let mut consts_f64: Vec<f64> = Vec::new();
        let mut const_slot_map: Vec<(u32, usize)> = Vec::new();

        let mut op_use = vec![0u32; n_ops];
        let mut op_def = vec![0u32; n_ops];
        let mut op_succs: Vec<(Option<usize>, Option<usize>)> = Vec::with_capacity(n_ops);

        {
            let mut add_reg = |r: u16| -> Option<usize> {
                if r >= 4096 {
                    return None;
                }
                min_regs_len = min_regs_len.max(r as usize + 1);
                if let Some(pos) = regs_used.iter().position(|&x| x == r) {
                    return Some(pos);
                }
                if regs_used.len() >= MAX_FP_REGS {
                    return None;
                }
                let pos = regs_used.len();
                regs_used.push(r);
                Some(pos)
            };

            let mut add_const = |cidx: u32| -> Option<usize> {
                if let Some(&(_, slot)) = const_slot_map.iter().find(|&&(ci, _)| ci == cidx) {
                    return Some(slot);
                }
                let v = *const_vals.get(cidx as usize)?;
                let f = val_as_f64_fast(v)?;
                if v.is_float() {
                    has_float_const = true;
                }
                let slot = consts_f64.len();
                if slot >= 4096 {
                    return None;
                }
                consts_f64.push(f);
                const_slot_map.push((cidx, slot));
                Some(slot)
            };

            let check_tgt = |t: u32| -> Option<usize> {
                let tu = t as usize;
                if tu >= loop_start && tu <= exit_ip {
                    Some(tu - loop_start)
                } else {
                    None
                }
            };

            for (bi, &op) in body.iter().enumerate() {
                match op {
                    Op::Add { dst, a, b }
                    | Op::AddNoWarnLhs { dst, a, b }
                    | Op::Sub { dst, a, b }
                    | Op::Mul { dst, a, b }
                    | Op::Div { dst, a, b }
                    | Op::NumEq { dst, a, b }
                    | Op::NumNe { dst, a, b }
                    | Op::NumLt { dst, a, b }
                    | Op::NumLe { dst, a, b }
                    | Op::NumGt { dst, a, b }
                    | Op::NumGe { dst, a, b } => {
                        let pa = add_reg(a)?;
                        let pb = add_reg(b)?;
                        let pd = add_reg(dst)?;
                        op_use[bi] |= (1u32 << pa) | (1u32 << pb);
                        op_def[bi] |= 1u32 << pd;
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::Move { dst, src } | Op::Neg { dst, src } | Op::AddImm { dst, src, .. } => {
                        let ps = add_reg(src)?;
                        let pd = add_reg(dst)?;
                        op_use[bi] |= 1u32 << ps;
                        op_def[bi] |= 1u32 << pd;
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::Inc { reg } | Op::Dec { reg } => {
                        let pr = add_reg(reg)?;
                        op_use[bi] |= 1u32 << pr;
                        op_def[bi] |= 1u32 << pr;
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::LoadConst { dst, idx: cidx } => {
                        add_const(cidx)?;
                        let pd = add_reg(dst)?;
                        op_def[bi] |= 1u32 << pd;
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::Jump { target } => {
                        let ti = check_tgt(target)?;
                        op_succs.push((Some(ti), None));
                    }
                    Op::JumpUnlessNumCmp { a, b, target, .. } => {
                        let ti = check_tgt(target)?;
                        let pa = add_reg(a)?;
                        let pb = add_reg(b)?;
                        op_use[bi] |= (1u32 << pa) | (1u32 << pb);
                        op_succs.push((Some(bi + 1), Some(ti)));
                    }
                    Op::JumpIfFalse { cond, target } | Op::JumpIfTrue { cond, target } => {
                        let ti = check_tgt(target)?;
                        let pc = add_reg(cond)?;
                        op_use[bi] |= 1u32 << pc;
                        op_succs.push((Some(bi + 1), Some(ti)));
                    }
                    Op::ClearReg { reg } => {
                        let pr = add_reg(reg)?;
                        op_def[bi] |= 1u32 << pr;
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                        for r in start..start.saturating_add(count) {
                            let pr = add_reg(r)?;
                            op_def[bi] |= 1u32 << pr;
                        }
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::DrainDestroys | Op::Nop => {
                        op_succs.push((Some(bi + 1), None));
                    }
                    _ => return None,
                }
            }
        }

        // Backward liveness fixpoint over `[0..=n_ops]`; node `n_ops` is exit (live_in = 0).
        let mut live_in = vec![0u32; n_ops + 1];
        loop {
            let mut changed = false;
            for bi in (0..n_ops).rev() {
                let mut out = 0u32;
                if let Some(s1) = op_succs[bi].0 {
                    out |= live_in[s1];
                }
                if let Some(s2) = op_succs[bi].1 {
                    out |= live_in[s2];
                }
                let lin = op_use[bi] | (out & !op_def[bi]);
                if lin != live_in[bi] {
                    live_in[bi] = lin;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let live_in_mask = live_in[0];

        let pos_of = |r: u16| -> usize {
            regs_used.iter().position(|&x| x == r).unwrap()
        };
        let fp_of = |r: u16| -> u32 { FP_POOL[pos_of(r)] };
        let const_slot_of = |cidx: u32| -> usize {
            const_slot_map.iter().find(|&&(ci, _)| ci == cidx).unwrap().1
        };

        // ABI: x0 = in_f64, x1 = consts_f64, x2 = out_f64, x3 = out_masks ([undef, written])
        // Scratch GP: x4 (temp), x5 (written_mask), x6 (undef_mask)
        // Scratch FP: d0, d7 = 1.0
        let mut code: Vec<u32> = Vec::with_capacity(256);
        code.push(movz_x(6, 0, 0));
        code.push(movz_x(5, 0, 0));
        code.push(fmov_d_one(7));

        for i in 0..regs_used.len() {
            let d = FP_POOL[i];
            if (live_in_mask & (1u32 << i)) != 0 {
                code.push(ldr_d_imm(d, 0, (i as u32) * 8)?);
            } else {
                code.push(fmov_d_from_x(d, 31)); // 0.0
            }
        }

        // Exact sets of registers that can ever hold UNDEF (cleared_regs) or Perl "" FALSE (cmp_regs),
        // plus branch-target flags so written_mask updates coalesce per basic block (0 overhead on
        // straight-line Mandelbrot/Nilakantha/Newton loops!).
        let mut cleared_regs: u32 = 0;
        let mut cmp_regs: u32 = 0;
        let mut is_block_start = vec![false; n_ops + 1];
        is_block_start[0] = true;
        for &op in body {
            match op {
                Op::ClearReg { reg } => cleared_regs |= 1u32 << pos_of(reg),
                Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                    for r in start..start.saturating_add(count) {
                        cleared_regs |= 1u32 << pos_of(r);
                    }
                }
                Op::NumEq { dst, .. }
                | Op::NumNe { dst, .. }
                | Op::NumLt { dst, .. }
                | Op::NumLe { dst, .. }
                | Op::NumGt { dst, .. }
                | Op::NumGe { dst, .. } => cmp_regs |= 1u32 << pos_of(dst),
                Op::Jump { target }
                | Op::JumpUnlessNumCmp { target, .. }
                | Op::JumpIfFalse { target, .. }
                | Op::JumpIfTrue { target, .. } => {
                    is_block_start[target as usize - loop_start] = true;
                }
                _ => {}
            }
        }
        if cmp_regs != 0 || cleared_regs != 0 {
            loop {
                let before_c = cmp_regs;
                let before_u = cleared_regs;
                for &op in body {
                    if let Op::Move { dst, src } = op {
                        let ps_bit = 1u32 << pos_of(src);
                        let pd_bit = 1u32 << pos_of(dst);
                        if (cmp_regs & ps_bit) != 0 {
                            cmp_regs |= pd_bit;
                        }
                        if (cleared_regs & ps_bit) != 0 {
                            cleared_regs |= pd_bit;
                        }
                    }
                }
                if cmp_regs == before_c && cleared_regs == before_u {
                    break;
                }
            }
        }

        let mut op_pcs: Vec<usize> = vec![0; n_ops + 1];
        let mut branch_patches: Vec<(usize, Option<u32>, usize)> = Vec::new();
        let mut deopt_eq_jumps: Vec<usize> = Vec::new();
        let mut block_written: u64 = 0;

        let flush_written = |code: &mut Vec<u32>, bw: &mut u64| -> Option<()> {
            let m = *bw;
            if m != 0 {
                if m.is_power_of_two() {
                    code.push(orr_x_bit(5, 5, m.trailing_zeros())?);
                } else {
                    emit_mov_imm64(code, 4, m);
                    code.push(orr_x(5, 5, 4));
                }
                *bw = 0;
            }
            Some(())
        };

        // x6 lower 32 bits = undef_mask, upper 32 bits = false_mask (for Perl "" false from NumCmp).
        let emit_mark_def = |code: &mut Vec<u32>,
                             bw: &mut u64,
                             pos: usize,
                             clear_false_if_cmp: bool| -> Option<()> {
            let bit = 1u32 << pos;
            if (cleared_regs & bit) != 0 {
                code.push(and_x_not_bit(6, 6, pos as u32)?);
            }
            if clear_false_if_cmp && (cmp_regs & bit) != 0 {
                code.push(and_x_not_bit(6, 6, (pos + 32) as u32)?);
            }
            *bw |= 1u64 << pos;
            Some(())
        };

        for (bi, &op) in body.iter().enumerate() {
            if is_block_start[bi] {
                flush_written(&mut code, &mut block_written)?;
            }
            op_pcs[bi] = code.len();
            match op {
                Op::Add { dst, a, b } | Op::AddNoWarnLhs { dst, a, b } => {
                    code.push(fadd_d(fp_of(dst), fp_of(a), fp_of(b)));
                    emit_mark_def(&mut code, &mut block_written, pos_of(dst), true)?;
                }
                Op::Sub { dst, a, b } => {
                    code.push(fsub_d(fp_of(dst), fp_of(a), fp_of(b)));
                    emit_mark_def(&mut code, &mut block_written, pos_of(dst), true)?;
                }
                Op::Mul { dst, a, b } => {
                    code.push(fmul_d(fp_of(dst), fp_of(a), fp_of(b)));
                    emit_mark_def(&mut code, &mut block_written, pos_of(dst), true)?;
                }
                Op::Div { dst, a, b } => {
                    let db = fp_of(b);
                    code.push(fcmp_d_zero(db));
                    deopt_eq_jumps.push(code.len());
                    code.push(0); // b.eq deopt (div by zero)
                    code.push(fdiv_d(fp_of(dst), fp_of(a), db));
                    emit_mark_def(&mut code, &mut block_written, pos_of(dst), true)?;
                }
                Op::Neg { dst, src } => {
                    code.push(fneg_d(fp_of(dst), fp_of(src)));
                    emit_mark_def(&mut code, &mut block_written, pos_of(dst), true)?;
                }
                Op::AddImm { dst, src, imm } => {
                    emit_mov_imm64(&mut code, 4, imm as i64 as u64);
                    code.push(scvtf_d_x(0, 4));
                    code.push(fadd_d(fp_of(dst), fp_of(src), 0));
                    emit_mark_def(&mut code, &mut block_written, pos_of(dst), true)?;
                }
                Op::Move { dst, src } => {
                    let pd = pos_of(dst);
                    let ps = pos_of(src);
                    let dd = FP_POOL[pd];
                    let ds = FP_POOL[ps];
                    if dd != ds {
                        code.push(fmov_d_reg(dd, ds));
                    }
                    if pd != ps {
                        if (cleared_regs & (1u32 << ps)) != 0 {
                            code.push(and_x_not_bit(6, 6, pd as u32)?);
                            code.push(ubfx_x(4, 6, ps as u32, 1));
                            code.push(orr_x_lsl(6, 6, 4, pd as u32)?);
                        } else if (cleared_regs & (1u32 << pd)) != 0 {
                            code.push(and_x_not_bit(6, 6, pd as u32)?);
                        }
                        if (cmp_regs & (1u32 << ps)) != 0 {
                            code.push(and_x_not_bit(6, 6, (pd + 32) as u32)?);
                            code.push(ubfx_x(4, 6, (ps + 32) as u32, 1));
                            code.push(orr_x_lsl(6, 6, 4, (pd + 32) as u32)?);
                        } else if (cmp_regs & (1u32 << pd)) != 0 {
                            code.push(and_x_not_bit(6, 6, (pd + 32) as u32)?);
                        }
                    }
                    block_written |= 1u64 << pd;
                }
                Op::Inc { reg } => {
                    let dr = fp_of(reg);
                    code.push(fadd_d(dr, dr, 7));
                    emit_mark_def(&mut code, &mut block_written, pos_of(reg), true)?;
                }
                Op::Dec { reg } => {
                    let dr = fp_of(reg);
                    code.push(fsub_d(dr, dr, 7));
                    emit_mark_def(&mut code, &mut block_written, pos_of(reg), true)?;
                }
                Op::LoadConst { dst, idx: cidx } => {
                    let slot = const_slot_of(cidx);
                    code.push(ldr_d_imm(fp_of(dst), 1, (slot as u32) * 8)?);
                    emit_mark_def(&mut code, &mut block_written, pos_of(dst), true)?;
                }
                Op::NumEq { dst, a, b }
                | Op::NumNe { dst, a, b }
                | Op::NumLt { dst, a, b }
                | Op::NumLe { dst, a, b }
                | Op::NumGt { dst, a, b }
                | Op::NumGe { dst, a, b } => {
                    let pd = pos_of(dst);
                    code.push(fcmp_d(fp_of(a), fp_of(b)));
                    let cond = match op {
                        Op::NumEq { .. } => COND_EQ,
                        Op::NumNe { .. } => COND_NE,
                        Op::NumLt { .. } => COND_MI,
                        Op::NumLe { .. } => COND_LS,
                        Op::NumGt { .. } => COND_GT,
                        _ => COND_GE,
                    };
                    code.push(cset_x(4, cond));
                    code.push(scvtf_d_x(FP_POOL[pd], 4));
                    // Preserve Perl "" (Value::FALSE) in x6[pd+32] when comparison is false
                    // (NZCV flags from fcmp_d remain intact across cset/scvtf/and).
                    code.push(and_x_not_bit(6, 6, (pd + 32) as u32)?);
                    code.push(cset_x(4, cond ^ 1));
                    code.push(orr_x_lsl(6, 6, 4, (pd + 32) as u32)?);
                    emit_mark_def(&mut code, &mut block_written, pd, false)?;
                }
                Op::Jump { target } => {
                    flush_written(&mut code, &mut block_written)?;
                    branch_patches.push((code.len(), None, target as usize - loop_start));
                    code.push(0);
                }
                Op::JumpUnlessNumCmp { cmp, a, b, target } => {
                    flush_written(&mut code, &mut block_written)?;
                    code.push(fcmp_d(fp_of(a), fp_of(b)));
                    let inv_cond = match cmp {
                        0 => COND_PL, // jump unless <
                        1 => COND_HI, // jump unless <=
                        2 => COND_LE, // jump unless >
                        3 => COND_LT, // jump unless >=
                        4 => COND_NE, // jump unless ==
                        _ => COND_EQ, // jump unless !=
                    };
                    branch_patches.push((code.len(), Some(inv_cond), target as usize - loop_start));
                    code.push(0);
                }
                Op::JumpIfFalse { cond, target } => {
                    flush_written(&mut code, &mut block_written)?;
                    code.push(fcmp_d_zero(fp_of(cond)));
                    branch_patches.push((code.len(), Some(COND_EQ), target as usize - loop_start));
                    code.push(0);
                }
                Op::JumpIfTrue { cond, target } => {
                    flush_written(&mut code, &mut block_written)?;
                    code.push(fcmp_d_zero(fp_of(cond)));
                    branch_patches.push((code.len(), Some(COND_NE), target as usize - loop_start));
                    code.push(0);
                }
                Op::ClearReg { reg } => {
                    let p = pos_of(reg);
                    code.push(fmov_d_from_x(FP_POOL[p], 31));
                    code.push(orr_x_bit(6, 6, p as u32)?);
                    if (cmp_regs & (1u32 << p)) != 0 {
                        code.push(and_x_not_bit(6, 6, (p + 32) as u32)?);
                    }
                    block_written |= 1u64 << p;
                }
                Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                    let mut mask = 0u64;
                    for r in start..start.saturating_add(count) {
                        let p = pos_of(r);
                        code.push(fmov_d_from_x(FP_POOL[p], 31));
                        mask |= 1u64 << p;
                    }
                    emit_mov_imm64(&mut code, 4, mask);
                    code.push(orr_x(6, 6, 4));
                    block_written |= mask;
                    let false_clear = (mask as u32) & cmp_regs;
                    if false_clear != 0 {
                        emit_mov_imm64(&mut code, 4, (false_clear as u64) << 32);
                        code.push(bic_x(6, 6, 4));
                    }
                }
                Op::DrainDestroys | Op::Nop => {}
                _ => return None,
            }
        }

        flush_written(&mut code, &mut block_written)?;
        // Exit label (index `n_ops` == `back_edge_ip + 1`)
        op_pcs[n_ops] = code.len();
        for i in 0..regs_used.len() {
            code.push(str_d_imm(FP_POOL[i], 2, (i as u32) * 8)?);
        }
        code.push(str_x_imm(6, 3, 0)?);
        code.push(str_x_imm(5, 3, 8)?);
        code.push(movz_x(0, 0, 0));
        code.push(ret());

        let deopt_pc = code.len();
        code.push(movz_x(0, 1, 0));
        code.push(ret());

        for (src_pc, cond_opt, tgt_bi) in branch_patches {
            let off = op_pcs[tgt_bi] as i32 - src_pc as i32;
            code[src_pc] = match cond_opt {
                Some(c) => b_cond(c, off),
                None => b_uncond(off),
            };
        }
        for j in deopt_eq_jumps {
            code[j] = b_cond(COND_EQ, deopt_pc as i32 - j as i32);
        }

        let mem = emit_mmap_exec(&code)?;
        let func: FloatLoopFn = unsafe { std::mem::transmute(mem) };
        Some(CompiledLoop::FloatWhile(FloatWhileLoop {
            mem,
            size: PAGE_SIZE,
            func,
            regs_used,
            live_in_mask,
            min_regs_len,
            consts_f64,
            has_float_const,
        }))
    }

    /// Try to JIT-compile a counted floating-point / array-indexed `ForIntStep` loop
    /// `[body_start..=back_edge_ip]` to native ARM64 F64 machine code with direct NaN-boxed
    /// `Vec<Value>` array loads/stores and `FSQRT`.
    #[cold]
    #[inline(never)]
    pub fn try_compile_float_for_loop(
        ops: &[Op],
        body_start: usize,
        back_edge_ip: usize,
        const_vals: &[Value],
    ) -> Option<CompiledLoop> {
        let Op::ForIntStep {
            idx,
            limit,
            step,
            inclusive,
            loop_target,
        } = ops[back_edge_ip]
        else {
            return None;
        };
        if loop_target as usize != body_start || body_start >= back_edge_ip || step == 0 {
            return None;
        }
        let body = &ops[body_start..back_edge_ip];
        if body.len() > 160 {
            return None;
        }
        let n_ops = body.len();

        let mut regs_used: Vec<u16> = Vec::new();
        let mut arr_regs: Vec<(u16, bool)> = Vec::new(); // (reg, is_written)
        let mut min_regs_len: usize = 0;
        let mut has_clears = false;
        let mut consts_f64: Vec<f64> = Vec::new();
        let mut const_slot_map: Vec<(u32, usize)> = Vec::new();

        // Recognize 3-op `ClearList; PushList { src }; CallBuiltin { dst, Sqrt, Scalar }`
        let mut sqrt_start = vec![None::<(u16, u16)>; n_ops]; // (src, dst) at bi of ClearList
        let mut skip_op = vec![false; n_ops];
        {
            let mut bi = 0;
            while bi + 2 < n_ops {
                if let (
                    Op::ClearList,
                    Op::PushList { src },
                    Op::CallBuiltin {
                        dst,
                        id,
                        fh_reg: u16::MAX,
                        ctx: Context::Scalar,
                    },
                ) = (body[bi], body[bi + 1], body[bi + 2])
                {
                    if id == BuiltinId::Sqrt as u16 {
                        sqrt_start[bi] = Some((src, dst));
                        skip_op[bi + 1] = true;
                        skip_op[bi + 2] = true;
                        bi += 3;
                        continue;
                    }
                }
                bi += 1;
            }
        }

        let mut op_use = vec![0u32; n_ops];
        let mut op_def = vec![0u32; n_ops];
        let mut op_succs: Vec<(Option<usize>, Option<usize>)> = vec![(None, None); n_ops];
        let mut write_count: usize = 0;
        let mut has_internal_branch = false;
        let mut has_backward_branch = false;
        let mut seen_write = false;
        let mut checked_read_keys: Vec<(u16, u16)> = Vec::new(); // (arr_reg, key_reg) verified in-bounds by IndexGet

        {
            let mut add_reg = |r: u16| -> Option<usize> {
                if r >= 4096 {
                    return None;
                }
                if let Some(pos) = regs_used.iter().position(|&x| x == r) {
                    return Some(pos);
                }
                if regs_used.len() >= MAX_FP_REGS {
                    return None;
                }
                let pos = regs_used.len();
                regs_used.push(r);
                Some(pos)
            };
            let mut add_arr = |r: u16, is_write: bool| -> Option<usize> {
                if r >= 4096 {
                    return None;
                }
                if let Some(pos) = arr_regs.iter().position(|&(x, _)| x == r) {
                    if is_write {
                        arr_regs[pos].1 = true;
                    }
                    return Some(pos);
                }
                if arr_regs.len() >= MAX_ARRAY_SLOTS {
                    return None;
                }
                let pos = arr_regs.len();
                arr_regs.push((r, is_write));
                Some(pos)
            };
            let mut add_const = |cidx: u32| -> Option<usize> {
                if let Some(&(_, slot)) = const_slot_map.iter().find(|&&(ci, _)| ci == cidx) {
                    return Some(slot);
                }
                let v = *const_vals.get(cidx as usize)?;
                let f = val_as_f64_fast(v)?;
                let slot = consts_f64.len();
                if slot >= 4096 {
                    return None;
                }
                consts_f64.push(f);
                const_slot_map.push((cidx, slot));
                Some(slot)
            };
            let check_tgt = |t: u32| -> Option<usize> {
                let tu = t as usize;
                if tu >= body_start && tu <= back_edge_ip {
                    Some(tu - body_start)
                } else {
                    None
                }
            };

            add_reg(idx)?;
            add_reg(limit)?;

            for bi in 0..n_ops {
                if skip_op[bi] {
                    op_succs[bi] = (Some(bi + 1), None);
                    continue;
                }
                if let Some((src, dst)) = sqrt_start[bi] {
                    if seen_write {
                        return None;
                    }
                    let ps = add_reg(src)?;
                    let pd = add_reg(dst)?;
                    op_use[bi] |= 1u32 << ps;
                    op_def[bi] |= 1u32 << pd;
                    checked_read_keys.retain(|&(_, kr)| kr != dst);
                    op_succs[bi] = (Some(bi + 3), None);
                    continue;
                }
                let op = body[bi];
                match op {
                    Op::Add { dst, a, b }
                    | Op::AddNoWarnLhs { dst, a, b }
                    | Op::Sub { dst, a, b }
                    | Op::Mul { dst, a, b }
                    | Op::NumEq { dst, a, b }
                    | Op::NumNe { dst, a, b }
                    | Op::NumLt { dst, a, b }
                    | Op::NumLe { dst, a, b }
                    | Op::NumGt { dst, a, b }
                    | Op::NumGe { dst, a, b } => {
                        let pa = add_reg(a)?;
                        let pb = add_reg(b)?;
                        let pd = add_reg(dst)?;
                        op_use[bi] |= (1u32 << pa) | (1u32 << pb);
                        op_def[bi] |= 1u32 << pd;
                        checked_read_keys.retain(|&(_, kr)| kr != dst);
                        op_succs[bi] = (Some(bi + 1), None);
                    }
                    Op::Div { dst, a, b } => {
                        if seen_write {
                            return None;
                        }
                        let pa = add_reg(a)?;
                        let pb = add_reg(b)?;
                        let pd = add_reg(dst)?;
                        op_use[bi] |= (1u32 << pa) | (1u32 << pb);
                        op_def[bi] |= 1u32 << pd;
                        checked_read_keys.retain(|&(_, kr)| kr != dst);
                        op_succs[bi] = (Some(bi + 1), None);
                    }
                    Op::Move { dst, src } | Op::Neg { dst, src } | Op::AddImm { dst, src, .. } => {
                        let ps = add_reg(src)?;
                        let pd = add_reg(dst)?;
                        op_use[bi] |= 1u32 << ps;
                        op_def[bi] |= 1u32 << pd;
                        checked_read_keys.retain(|&(_, kr)| kr != dst);
                        op_succs[bi] = (Some(bi + 1), None);
                    }
                    Op::Inc { reg } | Op::Dec { reg } => {
                        let pr = add_reg(reg)?;
                        op_use[bi] |= 1u32 << pr;
                        op_def[bi] |= 1u32 << pr;
                        checked_read_keys.retain(|&(_, kr)| kr != reg);
                        op_succs[bi] = (Some(bi + 1), None);
                    }
                    Op::LoadConst { dst, idx: cidx } => {
                        add_const(cidx)?;
                        let pd = add_reg(dst)?;
                        op_def[bi] |= 1u32 << pd;
                        checked_read_keys.retain(|&(_, kr)| kr != dst);
                        op_succs[bi] = (Some(bi + 1), None);
                    }
                    Op::IndexGet {
                        dst,
                        target,
                        key,
                        is_hash: false,
                    } => {
                        if seen_write {
                            return None;
                        }
                        add_arr(target, false)?;
                        let pk = add_reg(key)?;
                        let pd = add_reg(dst)?;
                        op_use[bi] |= 1u32 << pk;
                        op_def[bi] |= 1u32 << pd;
                        if !has_internal_branch {
                            checked_read_keys.push((target, key));
                        }
                        checked_read_keys.retain(|&(_, kr)| kr != dst);
                        op_succs[bi] = (Some(bi + 1), None);
                    }
                    Op::IndexSet {
                        target,
                        key,
                        val,
                        is_hash: false,
                    } => {
                        if key == u16::MAX {
                            return None;
                        }
                        add_arr(target, true)?;
                        let pk = add_reg(key)?;
                        let pv = add_reg(val)?;
                        op_use[bi] |= (1u32 << pk) | (1u32 << pv);
                        write_count += 1;
                        if write_count >= 2
                            && (has_internal_branch
                                || !checked_read_keys.iter().any(|&(ar, kr)| ar == target && kr == key))
                        {
                            return None;
                        }
                        seen_write = true;
                        op_succs[bi] = (Some(bi + 1), None);
                    }
                    Op::Jump { target } => {
                        let ti = check_tgt(target)?;
                        if skip_op.get(ti).copied().unwrap_or(false) {
                            return None;
                        }
                        if ti <= bi {
                            has_backward_branch = true;
                        }
                        has_internal_branch = true;
                        checked_read_keys.clear();
                        op_succs[bi] = (Some(ti), None);
                    }
                    Op::JumpUnlessNumCmp { a, b, target, .. } => {
                        let ti = check_tgt(target)?;
                        if skip_op.get(ti).copied().unwrap_or(false) {
                            return None;
                        }
                        if ti <= bi {
                            has_backward_branch = true;
                        }
                        let pa = add_reg(a)?;
                        let pb = add_reg(b)?;
                        op_use[bi] |= (1u32 << pa) | (1u32 << pb);
                        has_internal_branch = true;
                        checked_read_keys.clear();
                        op_succs[bi] = (Some(bi + 1), Some(ti));
                    }
                    Op::JumpIfFalse { cond, target } | Op::JumpIfTrue { cond, target } => {
                        let ti = check_tgt(target)?;
                        if skip_op.get(ti).copied().unwrap_or(false) {
                            return None;
                        }
                        if ti <= bi {
                            has_backward_branch = true;
                        }
                        let pc = add_reg(cond)?;
                        op_use[bi] |= 1u32 << pc;
                        has_internal_branch = true;
                        checked_read_keys.clear();
                        op_succs[bi] = (Some(bi + 1), Some(ti));
                    }
                    Op::ClearReg { reg } => {
                        let pr = add_reg(reg)?;
                        op_def[bi] |= 1u32 << pr;
                        has_clears = true;
                        checked_read_keys.retain(|&(_, kr)| kr != reg);
                        op_succs[bi] = (Some(bi + 1), None);
                    }
                    Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                        for r in start..start.saturating_add(count) {
                            let pr = add_reg(r)?;
                            op_def[bi] |= 1u32 << pr;
                            checked_read_keys.retain(|&(_, kr)| kr != r);
                        }
                        has_clears = true;
                        op_succs[bi] = (Some(bi + 1), None);
                    }
                    Op::DrainDestroys | Op::Nop => {
                        op_succs[bi] = (Some(bi + 1), None);
                    }
                    _ => return None,
                }
            }
        }

        // Reject array writes inside loops that contain an inner backward branch (e.g., an inner
        // `while` loop), because a deopt on a later inner iteration would re-execute earlier
        // in-place array mutations from the outer `loop_head`.
        if write_count > 0 && has_backward_branch {
            return None;
        }

        // Reject storing a potentially-FALSE NumCmp result directly into an array via IndexSet
        // (arrays store raw IEEE-754 f64 bits, not Perl's "" Value::FALSE).
        let has_num_cmp = body.iter().any(|op| {
            matches!(
                op,
                Op::NumEq { .. }
                    | Op::NumNe { .. }
                    | Op::NumLt { .. }
                    | Op::NumLe { .. }
                    | Op::NumGt { .. }
                    | Op::NumGe { .. }
            )
        });
        if (has_num_cmp || has_clears) && write_count > 0 {
            let mut non_num_regs: u32 = 0;
            for &op in body {
                match op {
                    Op::NumEq { dst, .. }
                    | Op::NumNe { dst, .. }
                    | Op::NumLt { dst, .. }
                    | Op::NumLe { dst, .. }
                    | Op::NumGt { dst, .. }
                    | Op::NumGe { dst, .. } => {
                        if let Some(p) = regs_used.iter().position(|&x| x == dst) {
                            non_num_regs |= 1u32 << p;
                        }
                    }
                    Op::ClearReg { reg } => {
                        if let Some(p) = regs_used.iter().position(|&x| x == reg) {
                            non_num_regs |= 1u32 << p;
                        }
                    }
                    Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                        for r in start..start.saturating_add(count) {
                            if let Some(p) = regs_used.iter().position(|&x| x == r) {
                                non_num_regs |= 1u32 << p;
                            }
                        }
                    }
                    _ => {}
                }
            }
            loop {
                let before = non_num_regs;
                for &op in body {
                    if let Op::Move { dst, src } = op {
                        if let (Some(ps), Some(pd)) = (
                            regs_used.iter().position(|&x| x == src),
                            regs_used.iter().position(|&x| x == dst),
                        ) {
                            if (non_num_regs & (1u32 << ps)) != 0 {
                                non_num_regs |= 1u32 << pd;
                            }
                        }
                    }
                }
                if non_num_regs == before {
                    break;
                }
            }
            for &op in body {
                if let Op::IndexSet {
                    val,
                    is_hash: false,
                    ..
                } = op
                {
                    if let Some(pv) = regs_used.iter().position(|&x| x == val) {
                        if (non_num_regs & (1u32 << pv)) != 0 {
                            return None;
                        }
                    }
                }
            }
        }

        // Ensure no array register is also used as a scalar FP register, and compute min_regs_len.
        for &r in &regs_used {
            min_regs_len = min_regs_len.max(r as usize + 1);
        }
        for &(ar, _) in &arr_regs {
            min_regs_len = min_regs_len.max(ar as usize + 1);
            if regs_used.contains(&ar) {
                return None;
            }
        }

        // Backward liveness fixpoint over `[0..=n_ops]` (node `n_ops` is the ForIntStep tail).
        let pos_of = |r: u16| -> usize { regs_used.iter().position(|&x| x == r).unwrap() };
        let idx_pos = pos_of(idx);
        let lim_pos = pos_of(limit);
        let mut live_in = vec![0u32; n_ops + 1];
        live_in[n_ops] = (1u32 << idx_pos) | (1u32 << lim_pos);
        loop {
            let mut changed = false;
            // ForIntStep at n_ops feeds back to node 0!
            let tail_in = (1u32 << idx_pos) | (1u32 << lim_pos) | live_in[0];
            if tail_in != live_in[n_ops] {
                live_in[n_ops] = tail_in;
                changed = true;
            }
            for bi in (0..n_ops).rev() {
                let mut out = 0u32;
                if let Some(s1) = op_succs[bi].0 {
                    out |= live_in[s1];
                }
                if let Some(s2) = op_succs[bi].1 {
                    out |= live_in[s2];
                }
                let lin = op_use[bi] | (out & !op_def[bi]);
                if lin != live_in[bi] {
                    live_in[bi] = lin;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let live_in_mask = live_in[0];
        let fp_of = |r: u16| -> u32 { FP_POOL[pos_of(r)] };
        let arr_slot_of = |r: u16| -> usize { arr_regs.iter().position(|&(x, _)| x == r).unwrap() };
        let const_slot_of = |cidx: u32| -> usize {
            const_slot_map.iter().find(|&&(ci, _)| ci == cidx).unwrap().1
        };

        // Append step constant if step != 1 && step != -1
        let step_const_slot = if step != 1 && step != -1 {
            let slot = consts_f64.len();
            consts_f64.push(step as f64);
            Some(slot)
        } else {
            None
        };

        // ABI: x0=in_f64, x1=consts_f64, x2=out_f64, x3=out_masks ([undef, written]), x4=arr_table
        // Scratch GP: x5=undef_mask, x6=0x7FFD, x7=CANON_NAN, x9..x12=temps, x13=any_write_done, x14=written_mask
        // Scratch FP: d0, d7=1.0
        let has_writes = write_count > 0;
        let track_written = has_internal_branch || has_writes;
        let static_written_mask: u32 =
            (1u32 << idx_pos) | op_def.iter().copied().fold(0u32, |a, b| a | b);
        let mut code: Vec<u32> = Vec::with_capacity(384);
        code.push(movz_x(5, 0, 0)); // x5 = undef_mask = 0
        code.push(movz_x(6, TAG_INT_SHIFTED, 0)); // x6 = 0x7FFD
        code.push(movz_x(7, (CANON_NAN >> 48) as u16, 48)); // x7 = 0x7FF8_0000_0000_0000
        if has_writes {
            code.push(movz_x(13, 0, 0)); // x13 = completed_iters_flag (0 = none yet, 1 = >=1)
        }
        if track_written {
            code.push(movz_x(14, 0, 0)); // x14 = written_mask
        }
        code.push(fmov_d_one(7)); // d7 = 1.0

        for i in 0..regs_used.len() {
            let d = FP_POOL[i];
            if (live_in_mask & (1u32 << i)) != 0 {
                code.push(ldr_d_imm(d, 0, (i as u32) * 8)?);
            } else {
                code.push(fmov_d_from_x(d, 31));
            }
        }

        let loop_head = code.len();
        if has_writes {
            // Checkpoint ALL regs_used + undef_mask + written_mask so mid-run deopt (rc==2)
            // preserves both live_in and non-live-in updates from completed iterations!
            for i in 0..regs_used.len() {
                code.push(str_d_imm(FP_POOL[i], 2, (i as u32) * 8)?);
            }
            code.push(str_x_imm(5, 3, 0)?);
            code.push(str_x_imm(14, 3, 8)?);
        }

        let mut op_pcs: Vec<usize> = vec![0; n_ops + 1];
        let mut branch_patches: Vec<(usize, Option<u32>, usize)> = Vec::new();
        let mut deopt_jumps: Vec<(usize, u32)> = Vec::new(); // (pc, cond)

        let emit_mark_def =
            |code: &mut Vec<u32>, pos: usize, track_undef: bool, clear_false: bool, track_wr: bool| -> Option<()> {
                if track_undef {
                    code.push(and_x_not_bit(5, 5, pos as u32)?);
                }
                if clear_false {
                    code.push(and_x_not_bit(5, 5, (pos + 32) as u32)?);
                }
                if track_wr {
                    code.push(orr_x_bit(14, 14, pos as u32)?);
                }
                Some(())
            };

        for bi in 0..n_ops {
            op_pcs[bi] = code.len();
            if skip_op[bi] {
                continue;
            }
            if let Some((src, dst)) = sqrt_start[bi] {
                let ds = fp_of(src);
                code.push(fcmp_d_zero(ds));
                deopt_jumps.push((code.len(), COND_MI)); // negative -> deopt
                code.push(0);
                code.push(fsqrt_d(fp_of(dst), ds));
                emit_mark_def(&mut code, pos_of(dst), has_clears, has_num_cmp, track_written)?;
                continue;
            }
            match body[bi] {
                Op::Add { dst, a, b } | Op::AddNoWarnLhs { dst, a, b } => {
                    code.push(fadd_d(fp_of(dst), fp_of(a), fp_of(b)));
                    emit_mark_def(&mut code, pos_of(dst), has_clears, has_num_cmp, track_written)?;
                }
                Op::Sub { dst, a, b } => {
                    code.push(fsub_d(fp_of(dst), fp_of(a), fp_of(b)));
                    emit_mark_def(&mut code, pos_of(dst), has_clears, has_num_cmp, track_written)?;
                }
                Op::Mul { dst, a, b } => {
                    code.push(fmul_d(fp_of(dst), fp_of(a), fp_of(b)));
                    emit_mark_def(&mut code, pos_of(dst), has_clears, has_num_cmp, track_written)?;
                }
                Op::Div { dst, a, b } => {
                    let db = fp_of(b);
                    code.push(fcmp_d_zero(db));
                    deopt_jumps.push((code.len(), COND_EQ));
                    code.push(0);
                    code.push(fdiv_d(fp_of(dst), fp_of(a), db));
                    emit_mark_def(&mut code, pos_of(dst), has_clears, has_num_cmp, track_written)?;
                }
                Op::Neg { dst, src } => {
                    code.push(fneg_d(fp_of(dst), fp_of(src)));
                    emit_mark_def(&mut code, pos_of(dst), has_clears, has_num_cmp, track_written)?;
                }
                Op::AddImm { dst, src, imm } => {
                    if imm == 1 {
                        code.push(fadd_d(fp_of(dst), fp_of(src), 7));
                    } else if imm == -1 {
                        code.push(fsub_d(fp_of(dst), fp_of(src), 7));
                    } else {
                        emit_mov_imm64(&mut code, 9, imm as i64 as u64);
                        code.push(scvtf_d_x(0, 9));
                        code.push(fadd_d(fp_of(dst), fp_of(src), 0));
                    }
                    emit_mark_def(&mut code, pos_of(dst), has_clears, has_num_cmp, track_written)?;
                }
                Op::Move { dst, src } => {
                    let pd = pos_of(dst);
                    let ps = pos_of(src);
                    let dd = FP_POOL[pd];
                    let ds = FP_POOL[ps];
                    if dd != ds {
                        code.push(fmov_d_reg(dd, ds));
                    }
                    if has_clears && pd != ps {
                        code.push(and_x_not_bit(5, 5, pd as u32)?);
                        code.push(ubfx_x(9, 5, ps as u32, 1));
                        code.push(orr_x_lsl(5, 5, 9, pd as u32)?);
                    }
                    if has_num_cmp && pd != ps {
                        code.push(and_x_not_bit(5, 5, (pd + 32) as u32)?);
                        code.push(ubfx_x(9, 5, (ps + 32) as u32, 1));
                        code.push(orr_x_lsl(5, 5, 9, (pd + 32) as u32)?);
                    }
                    if track_written {
                        code.push(orr_x_bit(14, 14, pd as u32)?);
                    }
                }
                Op::Inc { reg } => {
                    let dr = fp_of(reg);
                    code.push(fadd_d(dr, dr, 7));
                    emit_mark_def(&mut code, pos_of(reg), has_clears, has_num_cmp, track_written)?;
                }
                Op::Dec { reg } => {
                    let dr = fp_of(reg);
                    code.push(fsub_d(dr, dr, 7));
                    emit_mark_def(&mut code, pos_of(reg), has_clears, has_num_cmp, track_written)?;
                }
                Op::LoadConst { dst, idx: cidx } => {
                    let slot = const_slot_of(cidx);
                    code.push(ldr_d_imm(fp_of(dst), 1, (slot as u32) * 8)?);
                    emit_mark_def(&mut code, pos_of(dst), has_clears, has_num_cmp, track_written)?;
                }
                Op::IndexGet {
                    dst,
                    target,
                    key,
                    is_hash: false,
                } => {
                    let aslot = arr_slot_of(target) as u32;
                    let dk = fp_of(key);
                    let dd = fp_of(dst);
                    // Guard NaN key
                    code.push(fcmp_d(dk, dk));
                    deopt_jumps.push((code.len(), COND_VS));
                    code.push(0);
                    code.push(fcvtzs_x_d(11, dk)); // x11 = idx
                    code.push(ldr_x_imm(9, 4, aslot * 16)?); // x9 = ptr
                    code.push(ldr_x_imm(10, 4, aslot * 16 + 8)?); // x10 = len
                    code.push(cmp_x(11, 10));
                    deopt_jumps.push((code.len(), COND_HS)); // idx < 0 || idx >= len
                    code.push(0);
                    // Load raw Value & decode finite f64 fast path or TAG_INT slow path
                    code.push(ldr_x_reg_lsl3(12, 9, 11)); // +0
                    code.push(ubfx_x(10, 12, 52, 11)); // +1: 11-bit exponent
                    code.push(cmp_x_imm(10, 0x7FF)); // +2
                    code.push(b_cond(COND_EQ, 3)); // +3 -> +6 (slow tag/inf/nan)
                    code.push(fmov_d_from_x(dd, 12)); // +4: finite f64!
                    code.push(b_uncond(6)); // +5 -> +11 (done!)
                    code.push(lsr_x(10, 12, 48)); // +6
                    code.push(cmp_x(10, 6)); // +7: TAG_INT (0x7FFD)?
                    deopt_jumps.push((code.len(), COND_NE)); // +8 -> deopt
                    code.push(0);
                    code.push(sbfx_48(12, 12)); // +9
                    code.push(scvtf_d_x(dd, 12)); // +10
                    emit_mark_def(&mut code, pos_of(dst), has_clears, has_num_cmp, track_written)?;
                }
                Op::IndexSet {
                    target,
                    key,
                    val,
                    is_hash: false,
                } => {
                    let aslot = arr_slot_of(target) as u32;
                    let dk = fp_of(key);
                    let dv = fp_of(val);
                    code.push(fcmp_d(dk, dk));
                    deopt_jumps.push((code.len(), COND_VS));
                    code.push(0);
                    code.push(fcvtzs_x_d(11, dk)); // x11 = idx
                    code.push(ldr_x_imm(9, 4, aslot * 16)?); // x9 = ptr
                    code.push(ldr_x_imm(10, 4, aslot * 16 + 8)?); // x10 = len
                    code.push(cmp_x(11, 10));
                    deopt_jumps.push((code.len(), COND_HS));
                    code.push(0);
                    code.push(fmov_x_from_d(12, dv));
                    code.push(fcmp_d(dv, dv));
                    code.push(b_cond(COND_VC, 2)); // ordered -> skip canonical NaN move
                    code.push(orr_x(12, 31, 7)); // x12 = CANON_NAN
                    code.push(str_x_reg_lsl3(12, 9, 11));
                }
                Op::NumEq { dst, a, b }
                | Op::NumNe { dst, a, b }
                | Op::NumLt { dst, a, b }
                | Op::NumLe { dst, a, b }
                | Op::NumGt { dst, a, b }
                | Op::NumGe { dst, a, b } => {
                    let pd = pos_of(dst);
                    code.push(fcmp_d(fp_of(a), fp_of(b)));
                    let cond = match body[bi] {
                        Op::NumEq { .. } => COND_EQ,
                        Op::NumNe { .. } => COND_NE,
                        Op::NumLt { .. } => COND_MI,
                        Op::NumLe { .. } => COND_LS,
                        Op::NumGt { .. } => COND_GT,
                        _ => COND_GE,
                    };
                    code.push(cset_x(9, cond));
                    code.push(scvtf_d_x(FP_POOL[pd], 9));
                    code.push(and_x_not_bit(5, 5, (pd + 32) as u32)?);
                    code.push(cset_x(9, cond ^ 1));
                    code.push(orr_x_lsl(5, 5, 9, (pd + 32) as u32)?);
                    emit_mark_def(&mut code, pd, has_clears, false, track_written)?;
                }
                Op::Jump { target } => {
                    branch_patches.push((code.len(), None, target as usize - body_start));
                    code.push(0);
                }
                Op::JumpUnlessNumCmp { cmp, a, b, target } => {
                    code.push(fcmp_d(fp_of(a), fp_of(b)));
                    let inv_cond = match cmp {
                        0 => COND_PL,
                        1 => COND_HI,
                        2 => COND_LE,
                        3 => COND_LT,
                        4 => COND_NE,
                        _ => COND_EQ,
                    };
                    branch_patches.push((code.len(), Some(inv_cond), target as usize - body_start));
                    code.push(0);
                }
                Op::JumpIfFalse { cond, target } => {
                    code.push(fcmp_d_zero(fp_of(cond)));
                    branch_patches.push((code.len(), Some(COND_EQ), target as usize - body_start));
                    code.push(0);
                }
                Op::JumpIfTrue { cond, target } => {
                    code.push(fcmp_d_zero(fp_of(cond)));
                    branch_patches.push((code.len(), Some(COND_NE), target as usize - body_start));
                    code.push(0);
                }
                Op::ClearReg { reg } => {
                    let p = pos_of(reg);
                    code.push(fmov_d_from_x(FP_POOL[p], 31));
                    code.push(orr_x_bit(5, 5, p as u32)?);
                    if has_num_cmp {
                        code.push(and_x_not_bit(5, 5, (p + 32) as u32)?);
                    }
                    if track_written {
                        code.push(orr_x_bit(14, 14, p as u32)?);
                    }
                }
                Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                    let mut mask = 0u64;
                    for r in start..start.saturating_add(count) {
                        let p = pos_of(r);
                        code.push(fmov_d_from_x(FP_POOL[p], 31));
                        mask |= 1u64 << p;
                    }
                    emit_mov_imm64(&mut code, 9, mask);
                    code.push(orr_x(5, 5, 9));
                    if track_written {
                        code.push(orr_x(14, 14, 9));
                    }
                    if has_num_cmp {
                        emit_mov_imm64(&mut code, 9, mask << 32);
                        code.push(bic_x(5, 5, 9));
                    }
                }
                Op::DrainDestroys | Op::Nop => {}
                _ => return None,
            }
        }

        // ForIntStep tail (index n_ops)
        op_pcs[n_ops] = code.len();
        if has_writes {
            code.push(movz_x(13, 1, 0)); // >= 1 full iteration committed!
        }
        let d_idx = fp_of(idx);
        let d_lim = fp_of(limit);
        if step == 1 {
            code.push(fadd_d(d_idx, d_idx, 7));
        } else if step == -1 {
            code.push(fsub_d(d_idx, d_idx, 7));
        } else {
            let slot = step_const_slot.unwrap();
            code.push(ldr_d_imm(0, 1, (slot as u32) * 8)?);
            code.push(fadd_d(d_idx, d_idx, 0));
        }
        if has_clears {
            code.push(and_x_not_bit(5, 5, idx_pos as u32)?);
        }
        if has_num_cmp {
            code.push(and_x_not_bit(5, 5, (idx_pos + 32) as u32)?);
        }
        if track_written {
            code.push(orr_x_bit(14, 14, idx_pos as u32)?);
        }
        code.push(fcmp_d(d_idx, d_lim));
        let back_cond = if step >= 0 {
            if inclusive { COND_LS } else { COND_MI }
        } else if inclusive {
            COND_GE
        } else {
            COND_GT
        };
        let back_off = loop_head as i32 - code.len() as i32;
        code.push(b_cond(back_cond, back_off));

        // Normal loop completion: write all regs + undef_mask + written_mask, return 0.
        for i in 0..regs_used.len() {
            code.push(str_d_imm(FP_POOL[i], 2, (i as u32) * 8)?);
        }
        code.push(str_x_imm(5, 3, 0)?);
        if !track_written {
            emit_mov_imm64(&mut code, 14, static_written_mask as u64);
        }
        code.push(str_x_imm(14, 3, 8)?);
        code.push(movz_x(0, 0, 0));
        code.push(ret());

        let deopt_pc = code.len();
        if has_writes {
            // Return 1 if no iteration committed yet, else 2 (out_f64 holds exact loop_head checkpoint!).
            code.push(adds_x_imm(0, 13, 1));
        } else {
            code.push(movz_x(0, 1, 0));
        }
        code.push(ret());

        for (src_pc, cond_opt, tgt_bi) in branch_patches {
            let off = op_pcs[tgt_bi] as i32 - src_pc as i32;
            code[src_pc] = match cond_opt {
                Some(c) => b_cond(c, off),
                None => b_uncond(off),
            };
        }
        for (src_pc, cond) in deopt_jumps {
            code[src_pc] = b_cond(cond, deopt_pc as i32 - src_pc as i32);
        }

        let mem = emit_mmap_exec(&code)?;
        let func: FloatForFn = unsafe { std::mem::transmute(mem) };
        Some(CompiledLoop::FloatFor(FloatForLoop {
            mem,
            size: PAGE_SIZE,
            func,
            regs_used,
            live_in_mask,
            min_regs_len,
            consts_f64,
            arr_regs,
        }))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::Mutex;

        static JIT_PAGE_TEST_LOCK: Mutex<()> = Mutex::new(());

        #[test]
        fn arm64_checked_encoders_reject_out_of_range_and_unaligned() {
            assert!(ldr_x_imm(0, 1, 0).is_some());
            assert!(ldr_x_imm(0, 1, 0xFFF * 8).is_some());
            assert!(ldr_x_imm(0, 1, 0x1000 * 8).is_none());
            assert!(ldr_x_imm(0, 1, 4).is_none());

            assert!(str_x_imm(0, 1, 0xFFF * 8).is_some());
            assert!(str_x_imm(0, 1, 0x1000 * 8).is_none());
            assert!(str_x_imm(0, 1, 2).is_none());

            assert!(ldr_d_imm(0, 1, 0xFFF * 8).is_some());
            assert!(ldr_d_imm(0, 1, 0x1000 * 8).is_none());
            assert!(ldr_d_imm(0, 1, 1).is_none());

            assert!(str_d_imm(0, 1, 0xFFF * 8).is_some());
            assert!(str_d_imm(0, 1, 0x1000 * 8).is_none());
            assert!(str_d_imm(0, 1, 6).is_none());

            assert!(orr_x_bit(6, 6, 0).is_some());
            assert!(orr_x_bit(6, 6, 63).is_some());
            assert!(orr_x_bit(6, 6, 64).is_none());

            assert!(and_x_not_bit(6, 6, 63).is_some());
            assert!(and_x_not_bit(6, 6, 64).is_none());

            assert!(orr_x_lsl(6, 6, 3, 63).is_some());
            assert!(orr_x_lsl(6, 6, 3, 64).is_none());
        }

        #[test]
        fn jit_page_cap_enforced_and_reclaimed_on_drop() {
            let _lock = JIT_PAGE_TEST_LOCK.lock().unwrap();
            let ops = [
                Op::AddImm {
                    dst: 2,
                    src: 2,
                    imm: 1,
                },
                Op::ForIntStep {
                    idx: 0,
                    limit: 1,
                    step: 1,
                    inclusive: true,
                    loop_target: 0,
                },
            ];
            let before = JIT_PAGES_ALLOCATED.load(Ordering::Acquire);
            let mut live = Vec::new();
            for _ in before..MAX_JIT_PAGES {
                let compiled = try_compile_for_loop(&ops, 0, 1)
                    .expect("allocation under MAX_JIT_PAGES should succeed");
                live.push(compiled);
            }
            assert_eq!(JIT_PAGES_ALLOCATED.load(Ordering::Acquire), MAX_JIT_PAGES);
            assert!(
                try_compile_for_loop(&ops, 0, 1).is_none(),
                "allocation beyond MAX_JIT_PAGES must be rejected"
            );
            drop(live);
            assert_eq!(JIT_PAGES_ALLOCATED.load(Ordering::Acquire), before);
            assert!(try_compile_for_loop(&ops, 0, 1).is_some());
        }

        #[test]
        fn float_for_loop_rejects_aliasing_array_gc_ids() {
            let _lock = JIT_PAGE_TEST_LOCK.lock().unwrap();
            // for my $i (0..2) { $b[$i] = $a[$i] + 1.0 }
            let ops = [
                Op::IndexGet {
                    dst: 4,
                    target: 2,
                    key: 0,
                    is_hash: false,
                },
                Op::AddImm {
                    dst: 4,
                    src: 4,
                    imm: 1,
                },
                Op::IndexSet {
                    target: 3,
                    key: 0,
                    val: 4,
                    is_hash: false,
                },
                Op::ForIntStep {
                    idx: 0,
                    limit: 1,
                    step: 1,
                    inclusive: true,
                    loop_target: 0,
                },
            ];
            let compiled = try_compile_float_for_loop(&ops, 0, 3, &[])
                .expect("float array loop should compile");
            let mut heap = Heap::new();
            let a_id = heap.alloc(HeapObj::Array(vec![
                Value::from_f64(1.0),
                Value::from_f64(2.0),
                Value::from_f64(3.0),
            ]));
            let b_id = heap.alloc(HeapObj::Array(vec![
                Value::from_f64(0.0),
                Value::from_f64(0.0),
                Value::from_f64(0.0),
            ]));

            // Aliased slots (reg 2 and reg 3 point to same GcId) must be rejected cleanly.
            let mut aliased_regs = vec![
                Value::from_i48_unchecked(0),
                Value::from_i48_unchecked(2),
                Value::from_heap(a_id),
                Value::from_heap(a_id),
                Value::UNDEF,
            ];
            assert!(
                !compiled.run(&mut aliased_regs, &[], &mut heap, true),
                "aliased ArrSlot GcIds must not run in FloatForLoop"
            );

            // Distinct GcIds execute normally.
            let mut distinct_regs = vec![
                Value::from_i48_unchecked(0),
                Value::from_i48_unchecked(2),
                Value::from_heap(a_id),
                Value::from_heap(b_id),
                Value::UNDEF,
            ];
            assert!(compiled.run(&mut distinct_regs, &[], &mut heap, true));
            if let Some(HeapObj::Array(b_vec)) = heap.get(b_id) {
                assert_eq!(b_vec[0].as_float(), Some(2.0));
                assert_eq!(b_vec[1].as_float(), Some(3.0));
                assert_eq!(b_vec[2].as_float(), Some(4.0));
            } else {
                panic!("expected Array");
            }
        }

        #[test]
        fn jit_int_loop_releases_non_live_in_bigint_temp_without_leak() {
            // Regression test: an LCG loop whose iteration-0 interpreter pass leaves an
            // intermediate BigInt (> INT48_MAX) in a non-live-in temp register must still
            // enter the ARM64 IntLoop JIT and release the dead temp without leaking.
            let mut heap = Heap::new();
            let consts = vec![
                Value::from_i48_unchecked(1103515245),
                Value::from_i48_unchecked(12345),
                Value::from_i48_unchecked(0x7fff_ffff),
            ];
            let ops = vec![
                Op::LoadConst { dst: 4, idx: 0 },
                Op::Mul { dst: 3, a: 2, b: 4 },
                Op::LoadConst { dst: 4, idx: 1 },
                Op::Add { dst: 3, a: 3, b: 4 },
                Op::LoadConst { dst: 4, idx: 2 },
                Op::BitAnd { dst: 2, a: 3, b: 4 },
                Op::ForIntStep {
                    idx: 0,
                    limit: 1,
                    step: 1,
                    inclusive: false,
                    loop_target: 0,
                },
            ];
            let compiled = try_compile_for_loop_with_consts(&ops, 0, 6, Some(&consts))
                .expect("LCG loop should compile");

            // Simulate iteration-0 leaving a HeapObj::BigInt (> INT48_MAX) in non-live-in temp reg 3.
            let iter0_prod: i64 = 123_456_789_i64 * 1_103_515_245_i64;
            let iter0_state: i64 = (iter0_prod + 12_345) & 0x7fff_ffff;
            let stale_bigint = Value::from_i64(iter0_prod, &mut heap);
            assert!(stale_bigint.is_heap(), "product must allocate BigInt");
            let mut regs = vec![
                Value::from_i48_unchecked(1),
                Value::from_i48_unchecked(100),
                Value::from_i48_unchecked(iter0_state),
                stale_bigint,
                Value::from_i48_unchecked(0x7fff_ffff),
            ];

            assert!(
                compiled.run(&mut regs, &consts, &mut heap, true),
                "IntLoop must accept unblessed BigInt in non-live-in temp register"
            );
            // Expected final state after 100 iterations from 123456789
            let mut expected = 123_456_789_i64;
            for _ in 0..100 {
                expected = (expected * 1_103_515_245 + 12_345) & 0x7fff_ffff;
            }
            assert_eq!(regs[2].as_inline_int(), Some(expected));
            assert_eq!(regs[0].as_inline_int(), Some(100));
            // Release any final BigInt left in temp reg 3 and verify zero heap leaks.
            heap.release(regs[3]);
            assert_eq!(heap.stats.live_objects, 0, "stale non-live-in BigInt must be freed");
        }
    }
}

#[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
mod imp {
    use super::*;
    pub struct CompiledLoop;
    impl CompiledLoop {
        #[inline]
        pub fn run(
            &self,
            _regs: &mut [Value],
            _consts: &[Value],
            _heap: &mut Heap,
            _allow_arrays: bool,
        ) -> bool {
            false
        }
    }
    pub fn try_compile_for_loop(_ops: &[Op], _body_start: usize, _back_edge_ip: usize) -> Option<CompiledLoop> {
        None
    }
    pub fn try_compile_for_loop_with_consts(
        _ops: &[Op],
        _body_start: usize,
        _back_edge_ip: usize,
        _consts: Option<&[Value]>,
    ) -> Option<CompiledLoop> {
        None
    }
    #[cold]
    #[inline(never)]
    pub fn try_compile_float_while_loop(
        _ops: &[Op],
        _loop_start: usize,
        _back_edge_ip: usize,
        _const_vals: &[Value],
    ) -> Option<CompiledLoop> {
        None
    }
    #[cold]
    #[inline(never)]
    pub fn try_compile_float_for_loop(
        _ops: &[Op],
        _body_start: usize,
        _back_edge_ip: usize,
        _const_vals: &[Value],
    ) -> Option<CompiledLoop> {
        None
    }
}

pub use imp::{
    try_compile_float_for_loop, try_compile_float_while_loop, try_compile_for_loop,
    try_compile_for_loop_with_consts, CompiledLoop,
};
