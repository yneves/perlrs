//! Native AArch64 macOS Micro-JIT for hot counted integer loops (`Op::ForIntStep`).
//!
//! Zero external dependencies — emits ARM64 machine code directly into a `MAP_JIT`
//! mmap page and invalidates the instruction cache via `sys_icache_invalidate`.
//! Any 48-bit integer overflow cleanly returns a deopt status so the VM resumes
//! at the exact `ip` with zero loss of Perl semantics.

use crate::bytecode::Op;
use crate::gc::Heap;
use crate::value::Value;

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

    /// Signature: `extern "C" fn(regs: *const u64, consts: *const u64, out_i64: *mut i64) -> i64`
    /// Returns `0` on clean loop exit (with final i64 values written to `out_i64`),
    /// or `1` if overflow/non-int requires VM fallback (leaving `regs` untouched).
    pub type LoopFn =
        unsafe extern "C" fn(regs: *const u64, consts: *const u64, out_i64: *mut i64) -> i64;

    pub struct CompiledLoop {
        mem: *mut c_void,
        size: usize,
        func: LoopFn,
        regs_used: Vec<u16>,
        min_regs_len: usize,
        min_consts_len: usize,
    }

    impl Drop for CompiledLoop {
        fn drop(&mut self) {
            if !self.mem.is_null() && self.mem != MAP_FAILED {
                unsafe {
                    munmap(self.mem, self.size);
                }
            }
        }
    }

    impl CompiledLoop {
        #[inline]
        pub fn run(&self, regs: &mut [Value], consts: &[Value], heap: &mut Heap) -> bool {
            if regs.len() < self.min_regs_len || consts.len() < self.min_consts_len {
                return false;
            }
            let mut out = [0i64; 10];
            let rc = unsafe {
                (self.func)(
                    regs.as_ptr() as *const u64,
                    consts.as_ptr() as *const u64,
                    out.as_mut_ptr(),
                )
            };
            if rc == 0 {
                // Prologue verified every touched reg held TAG_INT (non-heap), so overwrite is safe.
                for (i, &r) in self.regs_used.iter().enumerate() {
                    regs[r as usize] = Value::from_i64(out[i], heap);
                }
                true
            } else {
                false
            }
        }
    }

    // ARM64 encoding helpers (registers 0..31)
    #[inline]
    fn ldr_x_imm(rt: u32, rn: u32, byte_off: u32) -> u32 {
        let imm12 = byte_off >> 3;
        debug_assert!(imm12 <= 0xFFF, "ARM64 ldr imm12 out of range: {imm12}");
        0xF940_0000 | (imm12 << 10) | (rn << 5) | rt
    }
    #[inline]
    fn str_x_imm(rt: u32, rn: u32, byte_off: u32) -> u32 {
        let imm12 = byte_off >> 3;
        debug_assert!(imm12 <= 0xFFF, "ARM64 str imm12 out of range: {imm12}");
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
        // SBFM Xd, Xn, #0, #47 -> sign-extend bits [47:0] to 64 bits
        0x9340_BC00 | (rn << 5) | rd
    }
    #[inline]
    fn asr_x_63(rd: u32, rn: u32) -> u32 {
        // SBFM Xd, Xn, #63, #63 -> sign bit broadcast across 64 bits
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
    fn orr_x(rd: u32, rn: u32, rm: u32) -> u32 {
        0xAA00_0000 | (rm << 16) | (rn << 5) | rd
    }
    #[inline]
    fn cmp_x(rn: u32, rm: u32) -> u32 {
        0xEB00_001F | (rm << 16) | (rn << 5)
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

    const COND_NE: u32 = 0x1;
    const COND_VS: u32 = 0x6;
    const COND_GE: u32 = 0xA;
    const COND_LT: u32 = 0xB;
    const COND_GT: u32 = 0xC;
    const COND_LE: u32 = 0xD;
    const TAG_INT_SHIFTED: u16 = 0x7FFD;

    /// Try to JIT-compile a pure-integer counted loop `[body_start..=back_edge_ip]`
    /// ending in `Op::ForIntStep`. Returns `None` if any op in the body isn't supported.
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
        if body.len() > 64 {
            return None;
        }

        // Collect all unique register slots touched in body + idx + limit (max 10 for ARM64 x9..x18).
        let mut regs_used: Vec<u16> = Vec::new();
        let mut min_regs_len: usize = 0;
        let mut min_consts_len: usize = 0;
        {
            let mut add_reg = |r: u16| -> Option<u32> {
                // Reject reg indices >= 4096 so ARM64 imm12 (byte_off >> 3) never overflows.
                if r >= 4096 {
                    return None;
                }
                min_regs_len = min_regs_len.max(r as usize + 1);
                if let Some(pos) = regs_used.iter().position(|&x| x == r) {
                    return Some(9 + pos as u32);
                }
                if regs_used.len() >= 10 {
                    return None;
                }
                let phys = 9 + regs_used.len() as u32;
                regs_used.push(r);
                Some(phys)
            };
            add_reg(idx)?;
            add_reg(limit)?;

            for &op in body {
                match op {
                    Op::Add { dst, a, b } | Op::Sub { dst, a, b } | Op::Mul { dst, a, b } => {
                        add_reg(dst)?;
                        add_reg(a)?;
                        add_reg(b)?;
                    }
                    Op::AddImm { dst, src, .. } | Op::Move { dst, src } => {
                        add_reg(dst)?;
                        add_reg(src)?;
                    }
                    Op::Inc { reg } | Op::Dec { reg } => {
                        add_reg(reg)?;
                    }
                    Op::LoadConst { dst, idx: cidx } => {
                        if cidx >= 4096 {
                            return None;
                        }
                        min_consts_len = min_consts_len.max(cidx as usize + 1);
                        add_reg(dst)?;
                    }
                    Op::Nop => {}
                    _ => return None,
                }
            }
        }

        let lookup = |r: u16| -> u32 {
            9 + regs_used.iter().position(|&x| x == r).unwrap() as u32
        };
        let p_idx = lookup(idx);
        let p_limit = lookup(limit);

        // x0 = regs ptr, x1 = consts ptr, x2 = out_i64 ptr
        // x3, x4 = scratch
        // x5 = TAG_INT_SHIFTED (0x7FFD) for fast type check
        // x9..x18 = unboxed 64-bit signed values
        let mut code: Vec<u32> = Vec::with_capacity(128);
        code.push(movz_x(5, TAG_INT_SHIFTED, 0));

        let mut deopt_ne_jumps: Vec<usize> = Vec::new();
        let mut deopt_vs_jumps: Vec<usize> = Vec::new();
        // Prologue: verify every touched register holds TAG_INT and unbox to x9..x18
        for (i, &r) in regs_used.iter().enumerate() {
            let phys = 9 + i as u32;
            code.push(ldr_x_imm(phys, 0, (r as u32) * 8));
            code.push(lsr_x(3, phys, 48));
            code.push(cmp_x(3, 5));
            deopt_ne_jumps.push(code.len());
            code.push(0); // patched to b.ne deopt
            code.push(sbfx_48(phys, phys));
        }

        // Loop body!
        let loop_head = code.len();
        for &op in body {
            match op {
                Op::Add { dst, a, b } => {
                    let pd = lookup(dst);
                    let pa = lookup(a);
                    let pb = lookup(b);
                    code.push(adds_x(pd, pa, pb));
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                }
                Op::Sub { dst, a, b } => {
                    let pd = lookup(dst);
                    let pa = lookup(a);
                    let pb = lookup(b);
                    code.push(subs_x(pd, pa, pb));
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                }
                Op::Mul { dst, a, b } => {
                    let pd = lookup(dst);
                    let pa = lookup(a);
                    let pb = lookup(b);
                    code.push(smulh_x(4, pa, pb));
                    code.push(mul_x(pd, pa, pb));
                    code.push(asr_x_63(3, pd));
                    code.push(cmp_x(3, 4));
                    deopt_ne_jumps.push(code.len());
                    code.push(0);
                }
                Op::AddImm { dst, src, imm } => {
                    let pd = lookup(dst);
                    let ps = lookup(src);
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
                }
                Op::Move { dst, src } => {
                    let pd = lookup(dst);
                    let ps = lookup(src);
                    if pd != ps {
                        code.push(orr_x(pd, 31, ps));
                    }
                }
                Op::Inc { reg } => {
                    let pr = lookup(reg);
                    code.push(adds_x_imm(pr, pr, 1));
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                }
                Op::Dec { reg } => {
                    let pr = lookup(reg);
                    code.push(subs_x_imm(pr, pr, 1));
                    deopt_vs_jumps.push(code.len());
                    code.push(0);
                }
                Op::LoadConst { dst, idx: cidx } => {
                    let pd = lookup(dst);
                    code.push(ldr_x_imm(pd, 1, (cidx as u32) * 8));
                    code.push(lsr_x(3, pd, 48));
                    code.push(cmp_x(3, 5));
                    deopt_ne_jumps.push(code.len());
                    code.push(0);
                    code.push(sbfx_48(pd, pd));
                }
                Op::Nop => {}
                _ => return None,
            }
        }

        // Back-edge: idx += step; cmp idx, limit; b.<cond> loop_head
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

        // Epilogue: store raw i64 outputs to out_i64[i]; Rust side boxes them safely.
        for (i, _) in regs_used.iter().enumerate() {
            let phys = 9 + i as u32;
            code.push(str_x_imm(phys, 2, (i as u32) * 8));
        }
        code.push(movz_x(0, 0, 0)); // return 0 (success)
        code.push(ret());

        // Deopt stub: return 1 (VM runs loop; `regs` untouched)
        let deopt_pc = code.len();
        code.push(movz_x(0, 1, 0));
        code.push(ret());

        // Patch deopt branches
        for j in deopt_ne_jumps {
            let off = deopt_pc as i32 - j as i32;
            code[j] = b_cond(COND_NE, off);
        }
        for j in deopt_vs_jumps {
            let off = deopt_pc as i32 - j as i32;
            code[j] = b_cond(COND_VS, off);
        }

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
        let func: LoopFn = unsafe { std::mem::transmute(mem) };
        Some(CompiledLoop {
            mem,
            size: PAGE_SIZE,
            func,
            regs_used,
            min_regs_len,
            min_consts_len,
        })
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
}

pub use imp::{try_compile_for_loop, CompiledLoop};
