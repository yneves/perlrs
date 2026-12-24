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
use crate::value::{Value, INT48_MAX, INT48_MIN};

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
mod imp {
    use super::*;
    use std::ffi::c_void;

    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const PROT_EXEC: i32 = 4;
    const MAP_PRIVATE: i32 = 0x0002;
    const MAP_ANON: i32 = 0x1000;
    const MAP_JIT: i32 = 0x0800;
    const MAP_FAILED: *mut c_void = !0usize as *mut c_void;
    const PAGE_SIZE: usize = 16384;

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

    pub type LoopFn =
        unsafe extern "C" fn(regs: *const u64, consts: *const u64, out_i64: *mut i64) -> i64;
    pub type FloatLoopFn =
        unsafe extern "C" fn(in_f64: *const f64, consts_f64: *const f64, out_f64: *mut f64, out_undef: *mut u64) -> i64;

    pub enum CompiledLoop {
        IntFor(IntLoop),
        FloatWhile(FloatWhileLoop),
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

    impl Drop for IntLoop {
        fn drop(&mut self) {
            if !self.mem.is_null() && self.mem != MAP_FAILED {
                unsafe {
                    munmap(self.mem, self.size);
                }
            }
        }
    }

    impl Drop for FloatWhileLoop {
        fn drop(&mut self) {
            if !self.mem.is_null() && self.mem != MAP_FAILED {
                unsafe {
                    munmap(self.mem, self.size);
                }
            }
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
        pub fn run(&self, regs: &mut [Value], consts: &[Value], heap: &mut Heap) -> bool {
            match self {
                CompiledLoop::IntFor(il) => il.run(regs, consts, heap),
                CompiledLoop::FloatWhile(fl) => fl.run(regs),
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
                } else if v.is_heap() {
                    return false;
                }
            }
            let mut out = [0i64; MAX_JIT_REGS + 1];
            let rc = unsafe {
                (self.func)(
                    regs.as_ptr() as *const u64,
                    consts.as_ptr() as *const u64,
                    out.as_mut_ptr(),
                )
            };
            if rc == 0 {
                let undef_mask = out[MAX_JIT_REGS] as u32;
                for (i, &r) in self.regs_used.iter().enumerate() {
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
        fn run(&self, regs: &mut [Value]) -> bool {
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
                } else if v.is_heap() {
                    return false;
                }
            }
            if !any_float {
                return false;
            }
            let mut out_f = [0.0f64; MAX_FP_REGS];
            let mut out_undef: u64 = 0;
            let rc = unsafe {
                (self.func)(
                    in_f.as_ptr(),
                    self.consts_f64.as_ptr(),
                    out_f.as_mut_ptr(),
                    &mut out_undef as *mut u64,
                )
            };
            if rc == 0 {
                let undef_mask = out_undef as u32;
                for (i, &r) in self.regs_used.iter().enumerate() {
                    if (undef_mask & (1u32 << i)) != 0 {
                        regs[r as usize] = Value::UNDEF;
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
    fn ldr_x_imm(rt: u32, rn: u32, byte_off: u32) -> u32 {
        let imm12 = byte_off >> 3;
        debug_assert!(imm12 <= 0xFFF);
        0xF940_0000 | (imm12 << 10) | (rn << 5) | rt
    }
    #[inline]
    fn str_x_imm(rt: u32, rn: u32, byte_off: u32) -> u32 {
        let imm12 = byte_off >> 3;
        debug_assert!(imm12 <= 0xFFF);
        0xF900_0000 | (imm12 << 10) | (rn << 5) | rt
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
    fn ldr_d_imm(rt: u32, rn: u32, byte_off: u32) -> u32 {
        let imm12 = byte_off >> 3;
        debug_assert!(imm12 <= 0xFFF);
        0xFD40_0000 | (imm12 << 10) | (rn << 5) | rt
    }
    #[inline]
    fn str_d_imm(rt: u32, rn: u32, byte_off: u32) -> u32 {
        let imm12 = byte_off >> 3;
        debug_assert!(imm12 <= 0xFFF);
        0xFD00_0000 | (imm12 << 10) | (rn << 5) | rt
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
    fn fcmp_d_zero(rn: u32) -> u32 {
        0x1E60_2008 | (rn << 5)
    }

    const COND_EQ: u32 = 0x0;
    const COND_NE: u32 = 0x1;
    const COND_MI: u32 = 0x4; // FP <
    const COND_PL: u32 = 0x5; // FP >= or NaN (not <)
    const COND_VS: u32 = 0x6;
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
            return None;
        }
        unsafe {
            pthread_jit_write_protect_np(0);
            std::ptr::copy_nonoverlapping(code.as_ptr() as *const u8, mem as *mut u8, byte_len);
            pthread_jit_write_protect_np(1);
            sys_icache_invalidate(mem, byte_len);
        }
        Some(mem)
    }

    /// Try to JIT-compile a pure-integer counted loop `[body_start..=back_edge_ip]`
    /// ending in `Op::ForIntStep`.
    pub fn try_compile_for_loop(ops: &[Op], body_start: usize, back_edge_ip: usize) -> Option<CompiledLoop> {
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
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::ClearRegsKeepStr { start, count } => {
                        for r in start..start.saturating_add(count) {
                            let pr = add_reg(r)?;
                            op_def[bi] |= 1u32 << pr;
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
        let live_in_mask = live_in[0] | (1u32 << 0) | (1u32 << 1);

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
        code.push(movz_x(6, 0, 0));

        let mut deopt_ne_jumps: Vec<usize> = Vec::new();
        let mut deopt_vs_jumps: Vec<usize> = Vec::new();

        for (i, &r) in regs_used.iter().enumerate() {
            let phys = PHYS_POOL[i];
            if (live_in_mask & (1u32 << i)) != 0 {
                code.push(ldr_x_imm(phys, 0, (r as u32) * 8));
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

        let emit_clear_undef_bit = |code: &mut Vec<u32>, pos: usize, track: bool| {
            if track {
                emit_mov_imm64(code, 3, 1u64 << pos);
                code.push(bic_x(6, 6, 3));
            }
        };

        for (bi, &op) in body.iter().enumerate() {
            op_pcs[bi] = code.len();
            match op {
                Op::Add { dst, a, b } => {
                    code.push(adds_x(phys_of(dst), phys_of(a), phys_of(b)));
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::Sub { dst, a, b } => {
                    code.push(subs_x(phys_of(dst), phys_of(a), phys_of(b)));
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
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
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::BitAnd { dst, a, b } => {
                    code.push(and_x(phys_of(dst), phys_of(a), phys_of(b)));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::BitOr { dst, a, b } => {
                    code.push(orr_x(phys_of(dst), phys_of(a), phys_of(b)));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::BitXor { dst, a, b } => {
                    code.push(eor_x(phys_of(dst), phys_of(a), phys_of(b)));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::Shr { dst, a, b } => {
                    code.push(asrv_x(phys_of(dst), phys_of(a), phys_of(b)));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::Shl { dst, a, b } => {
                    code.push(lslv_x(phys_of(dst), phys_of(a), phys_of(b)));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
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
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::Move { dst, src } => {
                    let pd = phys_of(dst);
                    let ps = phys_of(src);
                    if pd != ps {
                        code.push(orr_x(pd, 31, ps));
                    }
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::Inc { reg } => {
                    let pr = phys_of(reg);
                    code.push(adds_x_imm(pr, pr, 1));
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                    emit_clear_undef_bit(&mut code, pos_of(reg), has_clears);
                }
                Op::Dec { reg } => {
                    let pr = phys_of(reg);
                    code.push(subs_x_imm(pr, pr, 1));
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                    emit_clear_undef_bit(&mut code, pos_of(reg), has_clears);
                }
                Op::LoadConst { dst, idx: cidx } => {
                    let pd = phys_of(dst);
                    code.push(ldr_x_imm(pd, 1, (cidx as u32) * 8));
                    code.push(lsr_x(3, pd, 48));
                    code.push(cmp_x(3, 5));
                    deopt_ne_jumps.push(code.len());
                    code.push(0);
                    code.push(sbfx_48(pd, pd));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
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
                    emit_mov_imm64(&mut code, 3, 1u64 << pos_of(reg));
                    code.push(orr_x(6, 6, 3));
                }
                Op::ClearRegsKeepStr { start, count } => {
                    let mut mask = 0u64;
                    for r in start..start.saturating_add(count) {
                        mask |= 1u64 << pos_of(r);
                    }
                    emit_mov_imm64(&mut code, 3, mask);
                    code.push(orr_x(6, 6, 3));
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
            code.push(str_x_imm(PHYS_POOL[i], 2, (i as u32) * 8));
        }
        code.push(str_x_imm(6, 2, (MAX_JIT_REGS as u32) * 8));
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
        let mut has_clears = false;
        let mut has_float_const = false;
        let mut consts_f64: Vec<f64> = Vec::new();
        let mut const_slot_map: Vec<(u16, usize)> = Vec::new();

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

            let mut add_const = |cidx: u16| -> Option<usize> {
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
                        has_clears = true;
                        op_succs.push((Some(bi + 1), None));
                    }
                    Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                        for r in start..start.saturating_add(count) {
                            let pr = add_reg(r)?;
                            op_def[bi] |= 1u32 << pr;
                        }
                        has_clears = true;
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
        let const_slot_of = |cidx: u16| -> usize {
            const_slot_map.iter().find(|&&(ci, _)| ci == cidx).unwrap().1
        };

        // ABI: x0 = in_f64, x1 = consts_f64, x2 = out_f64, x3 = out_undef ptr
        // Scratch GP: x4, x5, x6 (undef_mask)
        // Scratch FP: d0, d7 = 1.0
        let mut code: Vec<u32> = Vec::with_capacity(256);
        code.push(movz_x(6, 0, 0));
        code.push(fmov_d_one(7));

        for i in 0..regs_used.len() {
            let d = FP_POOL[i];
            if (live_in_mask & (1u32 << i)) != 0 {
                code.push(ldr_d_imm(d, 0, (i as u32) * 8));
            } else {
                code.push(fmov_d_from_x(d, 31)); // 0.0
            }
        }

        let mut op_pcs: Vec<usize> = vec![0; n_ops + 1];
        let mut branch_patches: Vec<(usize, Option<u32>, usize)> = Vec::new();
        let mut deopt_eq_jumps: Vec<usize> = Vec::new();

        let emit_clear_undef_bit = |code: &mut Vec<u32>, pos: usize, track: bool| {
            if track {
                emit_mov_imm64(code, 4, 1u64 << pos);
                code.push(bic_x(6, 6, 4));
            }
        };

        for (bi, &op) in body.iter().enumerate() {
            op_pcs[bi] = code.len();
            match op {
                Op::Add { dst, a, b } => {
                    code.push(fadd_d(fp_of(dst), fp_of(a), fp_of(b)));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::Sub { dst, a, b } => {
                    code.push(fsub_d(fp_of(dst), fp_of(a), fp_of(b)));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::Mul { dst, a, b } => {
                    code.push(fmul_d(fp_of(dst), fp_of(a), fp_of(b)));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::Div { dst, a, b } => {
                    let db = fp_of(b);
                    code.push(fcmp_d_zero(db));
                    deopt_eq_jumps.push(code.len());
                    code.push(0); // b.eq deopt (div by zero)
                    code.push(fdiv_d(fp_of(dst), fp_of(a), db));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::Neg { dst, src } => {
                    code.push(fneg_d(fp_of(dst), fp_of(src)));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::AddImm { dst, src, imm } => {
                    emit_mov_imm64(&mut code, 4, imm as i64 as u64);
                    code.push(scvtf_d_x(0, 4));
                    code.push(fadd_d(fp_of(dst), fp_of(src), 0));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::Move { dst, src } => {
                    let dd = fp_of(dst);
                    let ds = fp_of(src);
                    if dd != ds {
                        code.push(fmov_d_reg(dd, ds));
                    }
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::Inc { reg } => {
                    let dr = fp_of(reg);
                    code.push(fadd_d(dr, dr, 7));
                    emit_clear_undef_bit(&mut code, pos_of(reg), has_clears);
                }
                Op::Dec { reg } => {
                    let dr = fp_of(reg);
                    code.push(fsub_d(dr, dr, 7));
                    emit_clear_undef_bit(&mut code, pos_of(reg), has_clears);
                }
                Op::LoadConst { dst, idx: cidx } => {
                    let slot = const_slot_of(cidx);
                    code.push(ldr_d_imm(fp_of(dst), 1, (slot as u32) * 8));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::NumEq { dst, a, b }
                | Op::NumNe { dst, a, b }
                | Op::NumLt { dst, a, b }
                | Op::NumLe { dst, a, b }
                | Op::NumGt { dst, a, b }
                | Op::NumGe { dst, a, b } => {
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
                    code.push(scvtf_d_x(fp_of(dst), 4));
                    emit_clear_undef_bit(&mut code, pos_of(dst), has_clears);
                }
                Op::Jump { target } => {
                    branch_patches.push((code.len(), None, target as usize - loop_start));
                    code.push(0);
                }
                Op::JumpUnlessNumCmp { cmp, a, b, target } => {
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
                    code.push(fcmp_d_zero(fp_of(cond)));
                    branch_patches.push((code.len(), Some(COND_EQ), target as usize - loop_start));
                    code.push(0);
                }
                Op::JumpIfTrue { cond, target } => {
                    code.push(fcmp_d_zero(fp_of(cond)));
                    branch_patches.push((code.len(), Some(COND_NE), target as usize - loop_start));
                    code.push(0);
                }
                Op::ClearReg { reg } => {
                    emit_mov_imm64(&mut code, 4, 1u64 << pos_of(reg));
                    code.push(orr_x(6, 6, 4));
                }
                Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                    let mut mask = 0u64;
                    for r in start..start.saturating_add(count) {
                        mask |= 1u64 << pos_of(r);
                    }
                    emit_mov_imm64(&mut code, 4, mask);
                    code.push(orr_x(6, 6, 4));
                }
                Op::DrainDestroys | Op::Nop => {}
                _ => return None,
            }
        }

        // Exit label (index `n_ops` == `back_edge_ip + 1`)
        op_pcs[n_ops] = code.len();
        for i in 0..regs_used.len() {
            code.push(str_d_imm(FP_POOL[i], 2, (i as u32) * 8));
        }
        code.push(str_x_imm(6, 3, 0));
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
}

#[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
mod imp {
    use super::*;
    pub struct CompiledLoop;
    impl CompiledLoop {
        #[inline]
        pub fn run(&self, _regs: &mut [Value], _consts: &[Value], _heap: &mut Heap) -> bool {
            false
        }
    }
    pub fn try_compile_for_loop(_ops: &[Op], _body_start: usize, _back_edge_ip: usize) -> Option<CompiledLoop> {
        None
    }
    pub fn try_compile_float_while_loop(
        _ops: &[Op],
        _loop_start: usize,
        _back_edge_ip: usize,
        _const_vals: &[Value],
    ) -> Option<CompiledLoop> {
        None
    }
}

pub use imp::{try_compile_float_while_loop, try_compile_for_loop, CompiledLoop};
