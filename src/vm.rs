use std::io::Write;
use std::process::Command;
use std::rc::Rc;

use rustc_hash::{FxHashMap, FxHashSet};

use crate::ast::CaseMode;
use crate::builtins;
use crate::bytecode::{warn_flags, CompiledSub, Context, GlobalSigil, Op, Reg};
use crate::compiler::{BuiltinId, Compiler};
use crate::gc::{GcId, GlobObj, Heap, HeapObj, IoInner, IoObj, PerlHash};
use crate::intern::{Interner, SymId};
use crate::jit::{
    try_compile_float_for_loop, try_compile_float_while_loop, try_compile_for_loop_with_consts,
    CompiledLoop,
};
use crate::lexer::apply_case_modes;
use crate::parser::Parser;
use crate::regex_engine::{apply_tr, CompiledRegex, RegexBackend, RegexCache, RegexFlags};
use crate::stdlib;
use crate::value::{perl_str_inc, Value, INT48_MAX, INT48_MIN};

#[inline(always)]
pub fn perl_mod_i64(a: i64, b: i64) -> i64 {
    let r = a.wrapping_rem(b);
    if r != 0 && ((r < 0) != (b < 0)) {
        r.wrapping_add(b)
    } else {
        r
    }
}

#[cold]
#[inline(never)]
fn perl_raw_bytes(s: &str) -> Vec<u8> {
    if s.chars().all(|c| (c as u32) <= 0xFF) {
        s.chars().map(|c| c as u8).collect()
    } else {
        s.as_bytes().to_vec()
    }
}

static RUN_LOOP_HOT: std::sync::OnceLock<fn(&mut Vm, usize) -> VmResult<Value>> =
    std::sync::OnceLock::new();

pub type ExecMatchHotFn = fn(
    &CompiledRegex,
    &str,
    Option<(PosKey, u64)>,
    bool,
    &mut CaptureBuf,
    &mut usize,
    &mut PosTable,
    &mut Option<(usize, regex::bytes::CaptureLocations)>,
    Option<bool>,
) -> (bool, Option<MatchInfo>);
pub type PushFrameHotFn = fn(&mut Vm, u32, Option<Value>, Vec<GcId>, Option<Reg>, Context) -> VmResult<()>;
pub type PopFrameHotFn = fn(&mut Vm) -> CallFrame;

static EXEC_MATCH_HOT: std::sync::OnceLock<ExecMatchHotFn> = std::sync::OnceLock::new();
static PUSH_FRAME_HOT: std::sync::OnceLock<PushFrameHotFn> = std::sync::OnceLock::new();
static POP_FRAME_HOT: std::sync::OnceLock<PopFrameHotFn> = std::sync::OnceLock::new();

pub fn register_vm_hot_hooks(
    run_loop: fn(&mut Vm, usize) -> VmResult<Value>,
    exec_match: ExecMatchHotFn,
    push_frame: PushFrameHotFn,
    pop_frame: PopFrameHotFn,
) {
    let _ = RUN_LOOP_HOT.set(run_loop);
    let _ = EXEC_MATCH_HOT.set(exec_match);
    let _ = PUSH_FRAME_HOT.set(push_frame);
    let _ = POP_FRAME_HOT.set(pop_frame);
}

pub fn register_run_loop_hot(f: fn(&mut Vm, usize) -> VmResult<Value>) {
    let _ = RUN_LOOP_HOT.set(f);
}

pub type VmResult<T> = Result<T, String>;
pub type NativeFn = fn(&mut Vm, Vec<Value>, Context) -> VmResult<Value>;

#[derive(Clone)]
pub enum SubEntry {
    Perl { func_id: u32, upvalues: Vec<GcId> },
    Native(NativeFn),
    Constant(Value),
    ConstantList(Vec<Value>),
}

#[derive(Clone)]
pub struct CachedMethod {
    pub epoch: u64,
    pub entry: SubEntry,
    pub is_autoload: bool,
    pub owner_pkg: SymId,
    pub code_cid: GcId,
}

pub enum LocalUndo {
    GlobalScalar { pkg: SymId, name: SymId, old: Value, old_pos: Option<(usize, u64)> },
    InputLineNo { old_val: Value, old_io: Option<GcId> },
    GlobalGlob {
        pkg: SymId,
        name: SymId,
        old_gid: Option<GcId>,
        fresh_gid: GcId,
        saved_slots: Option<(Option<GcId>, Option<GcId>, Option<GcId>, Option<GcId>, Option<Value>)>,
    },
    GlobalArray { pkg: SymId, name: SymId, old_aid: Option<GcId> },
    GlobalHash { pkg: SymId, name: SymId, old_hid: Option<GcId> },
    HashElem { id: GcId, key: String, old: Option<Value> },
    ArrayElem { id: GcId, idx: usize, old: Option<Value>, orig_len: usize },
    MatchState {
        captures: CaptureBuf,
        prematch: String,
        match_str: String,
        postmatch: String,
        preserve_match: bool,
        starts: Vec<Option<i64>>,
        ends: Vec<Option<i64>>,
        saved_mark_depth: usize,
    },
}

pub struct CallFrame {
    pub func_id: u32,
    pub ip: usize,
    pub base_reg: usize,
    pub dst_reg: Option<Reg>, // destination register in caller frame
    pub call_ctx: Context,
    pub arg_base: usize,
    pub arg_orig_base: usize,
    pub arg_len: usize,
    pub args_id: Option<GcId>,
    pub upvalues: Vec<GcId>,
    pub local_undo_mark: usize,
    pub local_marks_len: usize,
    pub package: SymId,
    pub warnings_mask: u32,
    pub return_to_host: bool,
    pub eval_text: Option<String>,
    pub method_ctx: Option<(SymId, SymId, SymId)>,
    pub callee_id: Option<GcId>,
    pub prev_list_written: bool,
    pub expect_lvalue: bool,
}

pub struct TryFrame {
    pub frame_depth: usize,
    pub push_ip: usize,
    pub catch_ip: usize,
    pub dst_reg: Reg,
    pub local_undo_mark: usize,
    pub local_marks_len: usize,
    pub eval_ctx: Context,
    pub line: u32,
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub enum PosKey {
    Cell(GcId, u32),
    Local(usize),
    Elem(GcId, u32, u64),
}

#[derive(Default)]
pub struct PosTable {
    pub map: FxHashMap<PosKey, (usize, u64)>,
    pub last: Option<(PosKey, usize, u64)>,
    /// Incremental `(key, sig, byte_pos, char_pos)` cache so repeated `pos($x)` reads/writes
    /// during `/g` loops on large UTF-8 strings run in O(1) amortized instead of O(N^2).
    pub char_cache: Option<(PosKey, u64, usize, usize)>,
    /// Incremented on every successful regex match to invalidate capture `$1..$N` pos entries.
    pub capture_gen: u32,
}

impl PosTable {
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.last.is_none() && self.map.is_empty()
    }

    #[inline(always)]
    pub fn get_copied(&self, key: &PosKey) -> Option<(usize, u64)> {
        if let Some((lk, lp, lsig)) = self.last {
            if lk == *key {
                return Some((lp, lsig));
            }
        }
        self.map.get(key).copied()
    }

    #[inline(always)]
    pub fn insert(&mut self, key: PosKey, val: (usize, u64)) {
        if let Some((lk, lp, lsig)) = self.last {
            if lk == key {
                self.last = Some((key, val.0, val.1));
                return;
            }
            self.map.insert(lk, (lp, lsig));
        }
        self.last = Some((key, val.0, val.1));
    }

    #[inline(always)]
    pub fn remove(&mut self, key: &PosKey) {
        if let Some((lk, _, _)) = self.last {
            if lk == *key {
                self.last = None;
            }
        }
        if let Some((ck, _, _, _)) = self.char_cache {
            if ck == *key {
                self.char_cache = None;
            }
        }
        if !self.map.is_empty() {
            self.map.remove(key);
        }
    }

    #[inline]
    fn byte_to_char_cached(
        &mut self,
        key: PosKey,
        sig: u64,
        text: &str,
        known_ascii: Option<bool>,
        byte_pos: usize,
    ) -> usize {
        let mut bp = byte_pos.min(text.len());
        if known_ascii == Some(true) {
            return bp;
        }
        while bp > 0 && !text.is_char_boundary(bp) {
            bp -= 1;
        }
        if let Some((ck, csig, cb, cc)) = self.char_cache {
            if ck == key && csig == sig && cb <= text.len() && text.is_char_boundary(cb) {
                let cp = if bp == cb {
                    cc
                } else if bp > cb {
                    cc + text[cb..bp].chars().count()
                } else {
                    cc.saturating_sub(text[bp..cb].chars().count())
                };
                self.char_cache = Some((key, sig, bp, cp));
                return cp;
            }
        }
        let cp = if text.is_ascii() {
            bp
        } else {
            text[..bp].chars().count()
        };
        self.char_cache = Some((key, sig, bp, cp));
        cp
    }

    #[inline]
    fn byte_to_char_readonly(
        &self,
        key: PosKey,
        sig: u64,
        text: &str,
        known_ascii: Option<bool>,
        byte_pos: usize,
    ) -> usize {
        let mut bp = byte_pos.min(text.len());
        if known_ascii == Some(true) {
            return bp;
        }
        while bp > 0 && !text.is_char_boundary(bp) {
            bp -= 1;
        }
        if let Some((ck, csig, cb, cc)) = self.char_cache {
            if ck == key && csig == sig && cb <= text.len() && text.is_char_boundary(cb) {
                return if bp == cb {
                    cc
                } else if bp > cb {
                    cc + text[cb..bp].chars().count()
                } else {
                    cc.saturating_sub(text[bp..cb].chars().count())
                };
            }
        }
        if text.is_ascii() {
            bp
        } else {
            text[..bp].chars().count()
        }
    }

    #[inline]
    fn char_to_byte_cached(
        &mut self,
        key: PosKey,
        sig: u64,
        text: &str,
        known_ascii: Option<bool>,
        char_pos: usize,
    ) -> usize {
        if known_ascii == Some(true) {
            return char_pos.min(text.len());
        }
        if let Some((ck, csig, cb, cc)) = self.char_cache {
            if ck == key && csig == sig && cb <= text.len() && text.is_char_boundary(cb) {
                if char_pos == cc {
                    return cb;
                }
                if char_pos > cc {
                    let delta = char_pos - cc;
                    let bp = text[cb..]
                        .char_indices()
                        .nth(delta)
                        .map(|(rel, _)| cb + rel)
                        .unwrap_or(text.len());
                    self.char_cache = Some((key, sig, bp, char_pos));
                    return bp;
                }
            }
        }
        let bp = if text.is_ascii() {
            char_pos.min(text.len())
        } else {
            text.char_indices()
                .nth(char_pos)
                .map(|(bi, _)| bi)
                .unwrap_or(text.len())
        };
        self.char_cache = Some((key, sig, bp, char_pos));
        bp
    }

    #[inline]
    pub fn retain_alive(&mut self, limit: usize, heap: &Heap) {
        match self.last {
            Some((PosKey::Local(idx), _, _)) if idx >= limit => self.last = None,
            Some((PosKey::Cell(id, g), _, _)) | Some((PosKey::Elem(id, g, _), _, _))
                if !heap.is_alive_gen(id, g) =>
            {
                self.last = None;
            }
            _ => {}
        }
        match self.char_cache {
            Some((PosKey::Local(idx), _, _, _)) if idx >= limit => self.char_cache = None,
            Some((PosKey::Cell(id, g), _, _, _)) | Some((PosKey::Elem(id, g, _), _, _, _))
                if !heap.is_alive_gen(id, g) =>
            {
                self.char_cache = None;
            }
            _ => {}
        }
        if !self.map.is_empty() {
            self.map.retain(|k, _| match *k {
                PosKey::Local(idx) => idx < limit,
                PosKey::Cell(id, g) | PosKey::Elem(id, g, _) => heap.is_alive_gen(id, g),
            });
        }
    }
}

#[derive(Clone)]
pub struct CaptureSlot {
    pub valid: bool,
    pub small: Value,
    pub buf: String,
}

impl Default for CaptureSlot {
    fn default() -> Self {
        Self {
            valid: false,
            small: Value::UNDEF,
            buf: String::new(),
        }
    }
}

#[derive(Clone, Default)]
pub struct CaptureBuf {
    pub slots: Vec<CaptureSlot>,
    pub len: usize,
}

impl CaptureBuf {
    #[inline(always)]
    pub fn clear(&mut self) {
        self.len = 0;
    }

    #[inline(always)]
    pub fn set_len(&mut self, nc: usize) {
        if self.slots.len() < nc {
            self.slots.resize_with(nc, CaptureSlot::default);
        }
        self.len = nc;
    }

    #[inline(always)]
    pub fn set(&mut self, idx: usize, slice: Option<&str>) {
        let slot = &mut self.slots[idx];
        match slice {
            Some(val) => {
                slot.valid = true;
                if let Some(sv) = Value::from_small_str(val) {
                    slot.small = sv;
                } else {
                    slot.small = Value::UNDEF;
                    slot.buf.clear();
                    slot.buf.push_str(val);
                }
            }
            None => {
                slot.valid = false;
                slot.small = Value::UNDEF;
            }
        }
    }

    #[inline(always)]
    pub fn load_val(&self, idx: usize, heap: &mut Heap) -> Value {
        if idx >= self.len {
            return Value::UNDEF;
        }
        let slot = &self.slots[idx];
        if !slot.valid {
            return Value::UNDEF;
        }
        if !slot.small.is_undef() {
            slot.small
        } else {
            heap.alloc_str_val(&slot.buf)
        }
    }

    fn last_valid_val(&self, heap: &mut Heap) -> Option<Value> {
        for slot in self.slots[..self.len].iter().rev() {
            if slot.valid {
                if !slot.small.is_undef() {
                    return Some(slot.small);
                }
                return Some(heap.alloc_str_val(&slot.buf));
            }
        }
        None
    }
}

pub const MAX_CALL_DEPTH: usize = 131072;
const MAX_HOST_REENTRANCY_DEPTH: u16 = 32;

#[inline(always)]
pub fn is_perl_ws(b: u8) -> bool {
    const MASK: u64 = (1u64 << b' ')
        | (1u64 << b'\t')
        | (1u64 << b'\n')
        | (1u64 << b'\r')
        | (1u64 << 0x0B)
        | (1u64 << 0x0C);
    b <= b' ' && ((MASK >> b) & 1) != 0
}

#[inline(always)]
pub fn decimal_len(n: usize) -> usize {
    if n < 10 {
        1
    } else if n < 100 {
        2
    } else if n < 1000 {
        3
    } else if n < 10000 {
        4
    } else if n < 100000 {
        5
    } else if n < 1000000 {
        6
    } else {
        7
    }
}

#[inline(always)]
pub fn fmt_usize_into_vec(n: usize, out: &mut Vec<u8>) {
    const D2: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
    if n < 10 {
        out.push(b'0' + n as u8);
    } else if n < 100 {
        let i = n * 2;
        out.extend_from_slice(&D2[i..i + 2]);
    } else if n < 1000 {
        out.push(b'0' + (n / 100) as u8);
        let i = (n % 100) * 2;
        out.extend_from_slice(&D2[i..i + 2]);
    } else if n < 10000 {
        let hi = (n / 100) * 2;
        let lo = (n % 100) * 2;
        let buf = [D2[hi], D2[hi + 1], D2[lo], D2[lo + 1]];
        out.extend_from_slice(&buf);
    } else if n < 100000 {
        let d0 = b'0' + (n / 10000) as u8;
        let r = n % 10000;
        let hi = (r / 100) * 2;
        let lo = (r % 100) * 2;
        let buf = [d0, D2[hi], D2[hi + 1], D2[lo], D2[lo + 1]];
        out.extend_from_slice(&buf);
    } else {
        let mut tmp = [0u8; 20];
        let mut i = 20usize;
        let mut v = n;
        while v > 0 {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        out.extend_from_slice(&tmp[i..]);
    }
}

#[cold]
#[inline(never)]
unsafe fn write_usize_large_at_ptr(n: usize, dst: *mut u8) -> usize {
    let mut tmp = [0u8; 20];
    let mut i = 20usize;
    let mut v = n;
    while v > 0 {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let l = 20 - i;
    std::ptr::copy_nonoverlapping(tmp.as_ptr().add(i), dst, l);
    l
}

#[inline(always)]
pub fn write_usize_at_ptr(n: usize, dst: *mut u8) -> usize {
    const D2: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
    unsafe {
        if n < 10 {
            *dst = b'0' + n as u8;
            1
        } else if n < 100 {
            let i = n * 2;
            std::ptr::copy_nonoverlapping(D2.as_ptr().add(i), dst, 2);
            2
        } else if n < 1000 {
            *dst = b'0' + (n / 100) as u8;
            let i = (n % 100) * 2;
            std::ptr::copy_nonoverlapping(D2.as_ptr().add(i), dst.add(1), 2);
            3
        } else if n < 10000 {
            let hi = (n / 100) * 2;
            let lo = (n % 100) * 2;
            std::ptr::copy_nonoverlapping(D2.as_ptr().add(hi), dst, 2);
            std::ptr::copy_nonoverlapping(D2.as_ptr().add(lo), dst.add(2), 2);
            4
        } else if n < 100000 {
            let hi = n / 10000;
            let r = n - hi * 10000;
            let i1 = (r / 100) * 2;
            let i2 = (r % 100) * 2;
            *dst = b'0' + hi as u8;
            std::ptr::copy_nonoverlapping(D2.as_ptr().add(i1), dst.add(1), 2);
            std::ptr::copy_nonoverlapping(D2.as_ptr().add(i2), dst.add(3), 2);
            5
        } else {
            write_usize_large_at_ptr(n, dst)
        }
    }
}

#[inline(always)]
pub fn write_i64_at_ptr(n: i64, dst: *mut u8) -> usize {
    if n < 0 {
        unsafe {
            *dst = b'-';
            1 + write_usize_at_ptr(n.unsigned_abs() as usize, dst.add(1))
        }
    } else {
        write_usize_at_ptr(n as usize, dst)
    }
}

#[cold]
#[inline(never)]
pub fn exec_mul_bigint_inplace(regs: &mut [Value], dst: Reg, p: i64, heap: &mut Heap) {
    let old = regs[dst as usize];
    if let Some(did) = old.as_heap() {
        if heap.rc_of(did) == 1 {
            if let Some(HeapObj::BigInt(ref mut bi)) = heap.get_mut(did) {
                *bi = p as i128;
                return;
            }
        }
    }
    let nv = Value::from_i128(p as i128, heap);
    regs[dst as usize] = nv;
    if old.is_heap() {
        heap.release(old);
    }
}

#[cold]
#[inline(never)]
pub fn exec_add_imm_bigint_inplace(regs: &mut [Value], dst: Reg, va: Value, imm: i16, heap: &mut Heap) -> bool {
    if let Some(aid) = va.as_heap() {
        if let Some(HeapObj::BigInt(bi)) = heap.get(aid) {
            if let Some(s) = bi.checked_add(imm as i128) {
                if s >= i64::MIN as i128 && s <= u64::MAX as i128 {
                    if s >= INT48_MIN as i128 && s <= INT48_MAX as i128 {
                        let slot = &mut regs[dst as usize];
                        let old = *slot;
                        *slot = Value::from_i48_unchecked(s as i64);
                        if old.is_heap() {
                            heap.release(old);
                        }
                        return true;
                    }
                    let old = regs[dst as usize];
                    if let Some(did) = old.as_heap() {
                        if heap.rc_of(did) == 1 {
                            if let Some(HeapObj::BigInt(ref mut dbi)) = heap.get_mut(did) {
                                *dbi = s;
                                return true;
                            }
                        }
                    }
                    let nv = Value::from_i128(s, heap);
                    regs[dst as usize] = nv;
                    if old.is_heap() {
                        heap.release(old);
                    }
                    return true;
                }
            }
        }
    }
    false
}

#[cold]
#[inline(never)]
pub fn exec_bitand_bigint(regs: &mut [Value], dst: Reg, va: Value, vb: Value, heap: &mut Heap) -> bool {
    let ia = va.as_inline_int().or_else(|| match va.as_heap().and_then(|id| heap.get(id)) {
        Some(HeapObj::BigInt(bi)) => Some(*bi as i64),
        _ => None,
    });
    let ib = vb.as_inline_int().or_else(|| match vb.as_heap().and_then(|id| heap.get(id)) {
        Some(HeapObj::BigInt(bi)) => Some(*bi as i64),
        _ => None,
    });
    if let (Some(ia), Some(ib)) = (ia, ib) {
        let r = (ia as u64) & (ib as u64);
        if r <= INT48_MAX as u64 {
            let slot = &mut regs[dst as usize];
            let old = *slot;
            *slot = Value::from_i48_unchecked(r as i64);
            if old.is_heap() {
                heap.release(old);
            }
            return true;
        }
    }
    false
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
pub fn compile_and_cache_jit_loop<'a>(
    jit_loops: &'a mut FxHashMap<(usize, usize), Option<CompiledLoop>>,
    fid: usize,
    back_ip: usize,
    ops: &[Op],
    loop_target: usize,
    const_vals: &[Value],
) -> Option<&'a CompiledLoop> {
    let can_jit = ops[loop_target..back_ip].iter().all(|o| match o {
        Op::Add { .. }
        | Op::AddNoWarnLhs { .. }
        | Op::Sub { .. }
        | Op::Mul { .. }
        | Op::Div { .. }
        | Op::Neg { .. }
        | Op::BitAnd { .. }
        | Op::BitOr { .. }
        | Op::BitXor { .. }
        | Op::Shr { .. }
        | Op::Shl { .. }
        | Op::AddImm { .. }
        | Op::Move { .. }
        | Op::Inc { .. }
        | Op::Dec { .. }
        | Op::LoadConst { .. }
        | Op::IndexGet { is_hash: false, .. }
        | Op::IndexSet { is_hash: false, .. }
        | Op::NumEq { .. }
        | Op::NumNe { .. }
        | Op::NumLt { .. }
        | Op::NumLe { .. }
        | Op::NumGt { .. }
        | Op::NumGe { .. }
        | Op::Jump { .. }
        | Op::JumpUnlessNumCmp { .. }
        | Op::JumpIfFalse { .. }
        | Op::JumpIfTrue { .. }
        | Op::ClearList
        | Op::PushList { .. }
        | Op::ClearReg { .. }
        | Op::ClearRegs { .. }
        | Op::ClearRegsKeepStr { .. }
        | Op::DrainDestroys
        | Op::Nop => true,
        Op::CallBuiltin {
            id,
            fh_reg: u16::MAX,
            ctx: Context::Scalar,
            ..
        } => *id == BuiltinId::Sqrt as u16,
        _ => false,
    });
    let compiled = if can_jit {
        try_compile_for_loop_with_consts(ops, loop_target, back_ip, Some(const_vals))
            .or_else(|| try_compile_float_for_loop(ops, loop_target, back_ip, const_vals))
    } else {
        None
    };
    if compiled.is_none() && jit_loops.is_empty() {
        return None;
    }
    jit_loops
        .entry((fid, back_ip))
        .insert_entry(compiled)
        .into_mut()
        .as_ref()
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
pub fn compile_and_cache_float_jit_loop<'a>(
    jit_loops: &'a mut FxHashMap<(usize, usize), Option<CompiledLoop>>,
    fid: usize,
    back_ip: usize,
    ops: &[Op],
    loop_target: usize,
    const_vals: &[Value],
) -> Option<&'a CompiledLoop> {
    let can_fp_jit = ops[loop_target..=back_ip].iter().all(|o| {
        matches!(
            o,
            Op::Add { .. }
                | Op::AddNoWarnLhs { .. }
                | Op::Sub { .. }
                | Op::Mul { .. }
                | Op::Div { .. }
                | Op::Neg { .. }
                | Op::AddImm { .. }
                | Op::Move { .. }
                | Op::Inc { .. }
                | Op::Dec { .. }
                | Op::LoadConst { .. }
                | Op::NumEq { .. }
                | Op::NumNe { .. }
                | Op::NumLt { .. }
                | Op::NumLe { .. }
                | Op::NumGt { .. }
                | Op::NumGe { .. }
                | Op::Jump { .. }
                | Op::JumpUnlessNumCmp { .. }
                | Op::JumpIfFalse { .. }
                | Op::JumpIfTrue { .. }
                | Op::ClearReg { .. }
                | Op::ClearRegs { .. }
                | Op::ClearRegsKeepStr { .. }
                | Op::DrainDestroys
                | Op::Nop
        )
    });
    let compiled = if can_fp_jit {
        try_compile_float_while_loop(ops, loop_target, back_ip, const_vals)
    } else {
        None
    };
    if compiled.is_none() && jit_loops.is_empty() {
        return None;
    }
    jit_loops
        .entry((fid, back_ip))
        .insert_entry(compiled)
        .into_mut()
        .as_ref()
}

/// Generation-guarded map from a container/cell `GcId` to its tied object `Value`.
/// Prevents a freed and reallocated `GcId` from ever inheriting a dead tie binding!
#[derive(Default)]
pub struct TiedMap {
    map: FxHashMap<GcId, (u32, Value)>,
}

impl TiedMap {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    #[inline]
    pub fn get_live(&self, id: GcId, heap: &Heap) -> Option<Value> {
        let &(g, v) = self.map.get(&id)?;
        if heap.is_alive_gen(id, g) {
            Some(v)
        } else {
            None
        }
    }

    #[inline]
    pub fn contains_live(&self, id: GcId, heap: &Heap) -> bool {
        self.get_live(id, heap).is_some()
    }

    #[inline]
    pub fn insert_live(&mut self, id: GcId, obj: Value, heap: &Heap) -> Option<Value> {
        self.map.insert(id, (heap.gen_of(id), obj)).map(|(_, old)| old)
    }

    #[inline]
    pub fn remove_live(&mut self, id: GcId) -> Option<Value> {
        self.map.remove(&id).map(|(_, old)| old)
    }

    #[cold]
    #[inline(never)]
    pub fn drain_dead(&mut self, heap: &Heap) -> Vec<Value> {
        let mut dead = Vec::new();
        self.map.retain(|&id, &mut (g, v)| {
            if !heap.is_alive_gen(id, g) {
                dead.push(v);
                false
            } else {
                true
            }
        });
        dead
    }
}

pub struct Vm {
    pub heap: Heap,
    pub interner: Interner,
    pub subs: Vec<CompiledSub>,
    pub stashes: FxHashMap<(SymId, SymId), GcId>,
    pub stash_hashes: FxHashMap<GcId, (SymId, u32)>,
    pub detached_globs: FxHashMap<(SymId, SymId), GcId>,
    pub detached_stashes: FxHashMap<GcId, Vec<(String, SymId, GcId)>>,
    pub stash_alias_groups: Vec<Vec<String>>,
    pub sig_hash_id: GcId,
    pub plus_hash_id: GcId,
    pub minus_hash_id: GcId,
    pub a_cell: GcId,
    pub b_cell: GcId,
    pub irs_cell: GcId,
    pub underscore_cell: GcId,
    pub lineno_cell: GcId,
    pub eval_err_cell: GcId,
    pub ascii_str_cache: Option<(GcId, u32, usize)>,
    pub scalar_ic4: [(SymId, SymId, GcId); 4],
    pub scalar_ic4_next: usize,
    pub container_ic4: [(GlobalSigil, SymId, SymId, GcId); 4],
    pub container_ic4_next: usize,
    pub native_entries: Vec<SubEntry>,
    pub method_ic: FxHashMap<(SymId, SymId), CachedMethod>,
    pub method_ic16: [(SymId, SymId, u32, SymId, GcId); 16],
    pub method_ic16_epoch: u64,
    pub bytes_capture_locs: Option<(usize, regex::bytes::CaptureLocations)>,
    pub sub_ic16: [(SymId, SymId, GcId); 32],
    pub sub_ic16_epoch: u64,
    pub upval_vec_pool: Vec<Vec<GcId>>,
    pub utf8_sym: SymId,
    pub re_sym: SymId,
    pub utf8_loaded: bool,
    pub re_loaded: bool,
    pub universal_loaded: bool,
    pub exec_name_loaded: bool,
    pub perl_ver_loaded: bool,
    pub isa_epoch: u64,
    pub pkg_gens: FxHashMap<SymId, u64>,
    pub isa_array_pkgs: FxHashMap<GcId, Vec<SymId>>,
    pub once_regex_cache: FxHashMap<(usize, usize), Rc<CompiledRegex>>,
    pub cached_split_arr: Option<GcId>,
    pub taint_mode: i8,
    pub unicode_flags: u32,
    pub main_file_name: String,
    pub disable_jit: bool,
    pub inc_loaded: FxHashMap<String, Value>,
    pub regex_cache: RegexCache,
    pub regs: Vec<Value>,
    pub arg_stack: Vec<Value>,
    pub jit_loops: FxHashMap<(usize, usize), Option<CompiledLoop>>,
    pub jit_rejected: Vec<Vec<u64>>,
    pub uses_match_vars: bool,
    pub pending_match_vars: Option<PendingMatchVars>,
    pub env_loaded: bool,
    pub sig_loaded: bool,
    pub frames: Vec<CallFrame>,
    pub try_stack: Vec<TryFrame>,
    pub local_undo: Vec<LocalUndo>,
    pub local_marks: Vec<usize>,
    pub list_buf: Vec<Value>,
    pub list_written: bool,
    pub case_buf: Vec<(Option<CaseMode>, String)>,
    pub each_iters: FxHashMap<u32, usize>,
    pub glob_iters: FxHashMap<(u32, usize), std::vec::IntoIter<String>>,
    pub match_once_fired: FxHashSet<(SymId, usize, usize)>,
    pub last_captures: CaptureBuf,
    pub last_prematch: String,
    pub last_postmatch: String,
    pub last_match: String,
    pub last_preserve_match: bool,
    pub last_match_pos: usize,
    pub pos_map: PosTable,
    pub end_ids: Vec<u32>,
    pub data_io: Option<GcId>,
    pub selected_fh: Option<GcId>,
    pub last_read_io: Option<GcId>,
    pub selected_fh_ret: Option<Value>,
    pub capture_stdout: Option<Vec<u8>>,
    pub capture_stderr: Option<Vec<u8>>,
    pub max_output_bytes: Option<usize>,
    pub rng_state: u64,
    pub rng_seeded: bool,
    pub requested_exit: Option<i32>,
    pub tap_count: usize,
    pub tap_planned: Option<usize>,
    pub destroy_depth: u32,
    pub argv_io: Option<GcId>,
    pub inplace_ext: Option<String>,
    pub current_pkg: SymId,
    pub overloads: FxHashMap<(SymId, String), Value>,
    pub tied_scalars: TiedMap,
    pub tied_arrays: TiedMap,
    pub tied_hashes: TiedMap,
    pub tied_handles: FxHashMap<GcId, Value>,
    pub imported_cvs: FxHashSet<(SymId, SymId)>,
    pub hint_snapshots: Vec<(i64, Vec<(String, Value)>)>,
    pub mro_c3_pkgs: FxHashSet<SymId>,
    pub is_forked_child: bool,
    pub regex_scalars: FxHashMap<GcId, Value>,
    pub formats: FxHashMap<(SymId, SymId), Value>,
    pub dbm_stores: FxHashMap<GcId, crate::perlfunc_ext::DbmFile>,
    pub dbm_iter_keys: FxHashMap<GcId, (Vec<String>, usize)>,
    pub dbm_registered: bool,
    pub const_subs: FxHashSet<(SymId, SymId)>,
    pub eval_seq: u64,
    pub has_sig_handlers: bool,
    pub pending_die_obj: Option<Value>,
    pub next_method_sym: SymId,
    pub maybe_next_method_sym: SymId,
    pub isa_array_ids: FxHashSet<GcId>,
    pub isa_array_mask: u64,
    pub deleted_array_slots: FxHashMap<GcId, FxHashSet<usize>>,
    pub readonly_ids: FxHashMap<GcId, u32>,
    pub readonly_hash_keys: FxHashSet<(GcId, u32, String)>,
    pub os_err_hash_id: GcId,
    pub match_saved_depth: usize,
    pub sv_yes_cell: Option<GcId>,
    pub sv_no_cell: Option<GcId>,
    pub sv_undef_cell: Option<GcId>,
    pub has_arg_lvalue_writer: bool,
    pub in_warn_handler: bool,
    pub anonymized_stashes: FxHashSet<SymId>,
    pub materialized_gvs: FxHashSet<(SymId, SymId)>,
    pub initial_current_sub: bool,
    pub initial_bitwise: bool,
    pub initial_mro_c3: bool,
    pub skip_exit_gc: bool,
    pub host_reentrancy_depth: u16,
    pub has_lvalue_substr: bool,
    pub in_inc_hook: bool,
    pub open_in_layer: Option<String>,
    pub open_out_layer: Option<String>,
    pub next_call_lvalue: bool,
    pub deleted_call_bindings: FxHashMap<(u32, usize), GcId>,
    pub current_begin_pc: Option<(u32, usize, u32)>,
    pub eval_begin_upvals: Vec<GcId>,
    pub in_die_handler: bool,
    pub die_hook_fired: bool,
    pub in_global_destruct: bool,
    pub in_tied_stderr: bool,
    pub re_debug: bool,
    pub re_debug_last_dyn: Option<Box<FxHashMap<(usize, usize), (String, String, bool)>>>,
    pub elem_ref_cells: FxHashMap<(GcId, u32, u64), (GcId, u32)>,
    #[cfg(not(target_arch = "wasm32"))]
    pub pending_inplace: Vec<(GcId, String, String, Option<String>, Option<std::fs::Permissions>)>,
    #[cfg(target_arch = "wasm32")]
    pub pending_inplace: Vec<(GcId, String, String, Option<String>)>,
    pub sub_proto_cache: FxHashMap<(SymId, SymId), String>,
    pub require_compile_hints: Option<Box<Vec<Option<(i64, Vec<(String, Value)>)>>>>,
}

impl Default for Vm {
    fn default() -> Self {
        Self::new()
    }
}

impl Vm {
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    pub fn new() -> Self {
        Self::new_with_interner(Interner::new())
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    pub fn new_with_interner(interner: Interner) -> Self {
        let mut vm = Self {
            heap: Heap::new(),
            interner,
            subs: Vec::new(),
            stashes: FxHashMap::with_capacity_and_hasher(32, Default::default()),
            stash_hashes: FxHashMap::default(),
            detached_globs: FxHashMap::default(),
            detached_stashes: FxHashMap::default(),
            stash_alias_groups: Vec::new(),
            sig_hash_id: GcId(u32::MAX),
            plus_hash_id: GcId(u32::MAX),
            minus_hash_id: GcId(u32::MAX),
            a_cell: GcId(u32::MAX),
            b_cell: GcId(u32::MAX),
            irs_cell: GcId(0),
            underscore_cell: GcId(0),
            lineno_cell: GcId(0),
            eval_err_cell: GcId(0),
            ascii_str_cache: None,
            scalar_ic4: [(SymId::EMPTY, SymId::EMPTY, GcId(0)); 4],
            scalar_ic4_next: 0,
            container_ic4: [(GlobalSigil::Array, SymId::EMPTY, SymId::EMPTY, GcId(0)); 4],
            container_ic4_next: 0,
            native_entries: Vec::new(),
            method_ic: FxHashMap::default(),
            method_ic16: [(SymId::EMPTY, SymId::EMPTY, u32::MAX, SymId::EMPTY, GcId(0)); 16],
            method_ic16_epoch: 0,
            bytes_capture_locs: None,
            sub_ic16: [(SymId::EMPTY, SymId::EMPTY, GcId(0)); 32],
            sub_ic16_epoch: 0,
            upval_vec_pool: Vec::new(),
            utf8_sym: SymId::EMPTY,
            re_sym: SymId::EMPTY,
            utf8_loaded: false,
            re_loaded: false,
            universal_loaded: false,
            exec_name_loaded: false,
            perl_ver_loaded: false,
            isa_epoch: 1,
            pkg_gens: FxHashMap::default(),
            isa_array_pkgs: FxHashMap::default(),
            once_regex_cache: FxHashMap::default(),
            cached_split_arr: None,
            taint_mode: 0,
            unicode_flags: 0,
            main_file_name: String::new(),
            disable_jit: std::env::var_os("PERLRS_NO_JIT").is_some(),
            inc_loaded: FxHashMap::default(),
            regex_cache: RegexCache::default(),
            regs: Vec::with_capacity(16),
            arg_stack: Vec::with_capacity(8),
            jit_loops: FxHashMap::default(),
            jit_rejected: Vec::new(),
            uses_match_vars: false,
            pending_match_vars: None,
            env_loaded: false,
            sig_loaded: false,
            frames: Vec::with_capacity(8),
            try_stack: Vec::new(),
            local_undo: Vec::new(),
            local_marks: Vec::new(),
            list_buf: Vec::new(),
            list_written: false,
            case_buf: Vec::new(),
            each_iters: FxHashMap::default(),
            glob_iters: FxHashMap::default(),
            match_once_fired: FxHashSet::default(),
            last_captures: CaptureBuf::default(),
            last_prematch: String::new(),
            last_postmatch: String::new(),
            last_match: String::new(),
            last_preserve_match: false,
            last_match_pos: 0,
            pos_map: PosTable::default(),
            end_ids: Vec::new(),
            data_io: None,
            selected_fh: None,
            last_read_io: None,
            selected_fh_ret: None,
            capture_stdout: None,
            capture_stderr: None,
            max_output_bytes: None,
            rng_state: 0x1234_ABCD_330E,
            rng_seeded: false,
            requested_exit: None,
            tap_count: 0,
            tap_planned: None,
            destroy_depth: 0,
            argv_io: None,
            inplace_ext: None,
            current_pkg: SymId::MAIN,
            overloads: FxHashMap::default(),
            tied_scalars: TiedMap::default(),
            tied_arrays: TiedMap::default(),
            tied_hashes: TiedMap::default(),
            tied_handles: FxHashMap::default(),
            imported_cvs: FxHashSet::default(),
            hint_snapshots: Vec::new(),
            mro_c3_pkgs: FxHashSet::default(),
            is_forked_child: false,
            regex_scalars: FxHashMap::default(),
            formats: FxHashMap::default(),
            dbm_stores: FxHashMap::default(),
            dbm_iter_keys: FxHashMap::default(),
            dbm_registered: false,
            const_subs: FxHashSet::default(),
            eval_seq: 0,
            has_sig_handlers: false,
            pending_die_obj: None,
            next_method_sym: SymId::EMPTY,
            maybe_next_method_sym: SymId::EMPTY,
            isa_array_ids: FxHashSet::default(),
            isa_array_mask: 0,
            deleted_array_slots: FxHashMap::default(),
            readonly_ids: FxHashMap::default(),
            readonly_hash_keys: FxHashSet::default(),
            os_err_hash_id: GcId(u32::MAX),
            match_saved_depth: 0,
            sv_yes_cell: None,
            sv_no_cell: None,
            sv_undef_cell: None,
            has_arg_lvalue_writer: false,
            in_warn_handler: false,
            anonymized_stashes: FxHashSet::default(),
            materialized_gvs: FxHashSet::default(),
            initial_current_sub: false,
            initial_bitwise: false,
            initial_mro_c3: false,
            skip_exit_gc: false,
            host_reentrancy_depth: 0,
            has_lvalue_substr: false,
            in_inc_hook: false,
            open_in_layer: None,
            open_out_layer: None,
            next_call_lvalue: false,
            deleted_call_bindings: FxHashMap::default(),
            current_begin_pc: None,
            eval_begin_upvals: Vec::new(),
            in_die_handler: false,
            die_hook_fired: false,
            in_global_destruct: false,
            in_tied_stderr: false,
            re_debug: false,
            re_debug_last_dyn: None,
            elem_ref_cells: FxHashMap::default(),
            pending_inplace: Vec::new(),
            sub_proto_cache: FxHashMap::default(),
            require_compile_hints: None,
        };
        vm.init_globals();
        vm
    }

    fn init_globals(&mut self) {
        // Default punctuation globals + cached cells for zero-stash-lookup hot paths
        let irs = Value::from_small_str("\n").unwrap();
        self.irs_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::IRS);
        self.heap.cell_set(self.irs_cell, irs);
        self.underscore_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::UNDERSCORE);
        self.lineno_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::INPUT_LINE_NO);
        self.eval_err_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::EVAL_ERR);
        let empty_err = Value::from_small_str("").unwrap();
        self.heap.cell_set(self.eval_err_cell, empty_err);
        self.next_method_sym = SymId::NEXT_METHOD_FULL;
        self.maybe_next_method_sym = SymId::MAYBE_NEXT_METHOD_FULL;
        self.utf8_sym = SymId::UTF8;
        self.re_sym = SymId::RE;

        // $", $^O, $$, %ENV, %SIG, $^X, $a/$b, UNIVERSAL::, utf8::, and re:: are populated lazily on first access.

        // Standard IO handles
        let stdin_id = self.heap.alloc(HeapObj::Io(Box::new(IoObj::stdin())));
        self.set_glob_io(SymId::MAIN, SymId::STDIN, stdin_id);
        self.heap.release_id(stdin_id);

        let stdout_id = self.heap.alloc(HeapObj::Io(Box::new(IoObj::stdout())));
        self.set_glob_io(SymId::MAIN, SymId::STDOUT, stdout_id);
        self.heap.release_id(stdout_id);

        let stderr_id = self.heap.alloc(HeapObj::Io(Box::new(IoObj::stderr())));
        self.set_glob_io(SymId::MAIN, SymId::STDERR, stderr_id);
        self.heap.release_id(stderr_id);

        // %ENV, %SIG, $^X, $a/$b, UNIVERSAL::, utf8::, and re:: are populated lazily on first access.

        // Pre-seed @INC with "."
        let inc_id = self.get_global_array(SymId::MAIN, SymId::INC);
        let dot = Value::from_small_str(".").unwrap();
        if let Some(HeapObj::Array(arr)) = self.heap.get_mut(inc_id) {
            arr.push(dot);
        }
    }

    #[inline]
    fn ensure_universal_loaded(&mut self) {
        if !self.universal_loaded {
            self.universal_loaded = true;
            self.register_native_sub(SymId::UNIVERSAL, SymId::ISA_METHOD, universal_isa);
            self.register_native_sub(SymId::UNIVERSAL, SymId::CAN, universal_can);
            self.register_native_sub(SymId::UNIVERSAL, SymId::DOES, universal_does);
            let ver_sym = self.interner.intern("VERSION");
            self.register_native_sub(SymId::UNIVERSAL, ver_sym, crate::stdlib::universal_version);
        }
    }

    pub fn set_argv(&mut self, args: &[String]) {
        let arr_id = self.get_global_array(SymId::MAIN, SymId::ARGV);
        if let Some(HeapObj::Array(arr)) = self.heap.get_mut(arr_id) {
            let old = std::mem::take(arr);
            for v in old {
                self.heap.release(v);
            }
        }
        for a in args {
            let sv = self.heap.alloc_str(a.clone());
            if let Some(HeapObj::Array(arr)) = self.heap.get_mut(arr_id) {
                arr.push(sv);
            }
        }
    }

    pub fn prepend_inc(&mut self, dir: &str) {
        let inc_id = self.get_global_array(SymId::MAIN, SymId::INC);
        let sv = self.heap.alloc_str(dir.to_owned());
        if let Some(HeapObj::Array(arr)) = self.heap.get_mut(inc_id) {
            arr.insert(0, sv);
        }
    }

    pub fn set_program_name(&mut self, name: &str) {
        let sv = self.heap.alloc_str(name.to_owned());
        self.set_global_scalar(SymId::MAIN, SymId::PROG_NAME, sv);
        self.heap.release(sv);
    }

    pub fn set_global_phase(&mut self, phase: &str) {
        let sym = self.interner.intern("^GLOBAL_PHASE");
        if let Some(sv) = Value::from_small_str(phase) {
            self.set_global_scalar(SymId::MAIN, sym, sv);
        } else {
            let sv = self.heap.alloc_str_slice(phase);
            self.set_global_scalar(SymId::MAIN, sym, sv);
            self.heap.release(sv);
        }
    }

    #[cold]
    #[inline(never)]
    fn run_global_destruct(&mut self) {
        if !self.heap.has_any_destroy
            && self.heap.purple_len() == 0
            && self.tied_scalars.is_empty()
            && self.tied_arrays.is_empty()
            && self.tied_hashes.is_empty()
            && self.tied_handles.is_empty()
        {
            return;
        }
        self.in_global_destruct = true;
        self.set_global_phase("DESTRUCT");
        let phase_sym = self.interner.intern("^GLOBAL_PHASE");
        let entries: Vec<((SymId, SymId), GcId)> = self.stashes.iter().map(|(&k, &v)| (k, v)).collect();
        for ((pkg, name), gid) in entries {
            let preserve_scalar = pkg == SymId::MAIN
                && (name == phase_sym
                    || name == SymId::IRS
                    || name == SymId::ORS
                    || name == SymId::LIST_SEP
                    || name == SymId::OSNAME
                    || name == SymId::PERL_VER
                    || name == SymId::EXEC_NAME
                    || name == SymId::PID
                    || name == SymId::EVAL_ERR
                    || name == SymId::UNDERSCORE
                    || name == SymId::INPUT_LINE_NO);
            let (scalar_id, array_id, hash_id) = match self.heap.get_mut(gid) {
                Some(HeapObj::Glob(g)) => (
                    if preserve_scalar { None } else { g.scalar.take() },
                    g.array.take(),
                    g.hash.take(),
                ),
                _ => (None, None, None),
            };
            if let Some(id) = scalar_id {
                self.heap.release_id(id);
            }
            if let Some(id) = array_id {
                self.heap.release_id(id);
            }
            if let Some(id) = hash_id {
                self.heap.release_id(id);
            }
        }
        self.drain_destroys();
        if self.heap.purple_len() > 0 || !self.heap.pending_destroys.is_empty() {
            for _ in 0..8 {
                if self.heap.collect_cycles() == 0 && self.heap.pending_destroys.is_empty() {
                    break;
                }
                self.drain_destroys();
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub fn reset_pkg_globals(&mut self, spec: &str) {
        if spec.is_empty() {
            return;
        }
        let mut ranges: Vec<(char, char)> = Vec::new();
        let chars: Vec<char> = spec.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if i + 2 < chars.len() && chars[i + 1] == '-' {
                ranges.push((chars[i], chars[i + 2]));
                i += 3;
            } else {
                ranges.push((chars[i], chars[i]));
                i += 1;
            }
        }
        let cur_pkg = self.current_package();
        let matching: Vec<GcId> = self
            .stashes
            .iter()
            .filter_map(|(&(pkg, sym), &gid)| {
                if pkg != cur_pkg {
                    return None;
                }
                let first = self.interner.resolve(sym).chars().next()?;
                if ranges.iter().any(|&(lo, hi)| first >= lo && first <= hi) {
                    Some(gid)
                } else {
                    None
                }
            })
            .collect();
        for gid in matching {
            let (sc, ar, ha) = match self.heap.get(gid) {
                Some(HeapObj::Glob(g)) => (g.scalar, g.array, g.hash),
                _ => (None, None, None),
            };
            if let Some(cid) = sc {
                if !matches!(self.heap.get(cid), Some(HeapObj::Glob(_))) && !self.is_readonly(cid) {
                    self.heap.cell_set(cid, Value::UNDEF);
                }
            }
            if let Some(aid) = ar {
                let old: Vec<Value> = match self.heap.get_mut(aid) {
                    Some(HeapObj::Array(v)) => std::mem::take(v),
                    _ => Vec::new(),
                };
                for v in old {
                    self.heap.release(v);
                }
            }
            if let Some(hid) = ha {
                let old: Vec<Value> = match self.heap.get_mut(hid) {
                    Some(HeapObj::Hash(h)) => {
                        let vals = h.values_vec();
                        *h = PerlHash::new();
                        vals
                    }
                    _ => Vec::new(),
                };
                for v in old {
                    self.heap.release(v);
                }
            }
        }
    }

    pub fn reset_match_once_in_current_pkg(&mut self) {
        let cur_pkg = self.current_package();
        self.match_once_fired.retain(|&(pkg, _, _)| pkg != cur_pkg);
    }

    #[cold]
    #[inline(never)]
    pub fn eval_str_standalone(&mut self, code: &str, _ctx: Context) -> Value {
        let cur_pkg = self.current_package();
        self.eval_seq += 1;
        let fname = format!("(eval {})", self.eval_seq);
        let empty = Value::from_small_str("").unwrap();
        self.heap.cell_set(self.eval_err_cell, empty);
        match self.run_source_in_file(code, &fname, cur_pkg) {
            Ok(val) => val,
            Err(err) => {
                let ev = self.heap.alloc_str(err);
                self.heap.cell_set(self.eval_err_cell, ev);
                self.heap.release(ev);
                Value::UNDEF
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub fn ensure_dbm_tie_registered(&mut self) {
        if self.dbm_registered {
            return;
        }
        self.dbm_registered = true;
        let pkg = self.interner.intern("PerlRS::DBM");
        let methods: [(&str, NativeFn); 9] = [
            ("TIEHASH", builtins::dbm_tiehash),
            ("FETCH", builtins::dbm_fetch),
            ("STORE", builtins::dbm_store),
            ("DELETE", builtins::dbm_delete),
            ("EXISTS", builtins::dbm_exists),
            ("FIRSTKEY", builtins::dbm_firstkey),
            ("NEXTKEY", builtins::dbm_nextkey),
            ("CLEAR", builtins::dbm_clear),
            ("UNTIE", builtins::dbm_untie),
        ];
        for (m, f) in methods {
            let sym = self.interner.intern(m);
            self.register_native_sub(pkg, sym, f);
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    pub fn run_source(&mut self, source: &str, file_name: &str) -> VmResult<Value> {
        let res = self.run_source_in_file(source, file_name, SymId::MAIN);
        self.finish_main_result(res)
    }

    pub fn run_compiled_source(
        &mut self,
        compiled: crate::compiler::CompiledProgram,
        source: &str,
        file_name: &str,
    ) -> VmResult<Value> {
        let res = self.exec_compiled_in_file(compiled, source, file_name, SymId::MAIN);
        self.finish_main_result(res)
    }

    #[inline]
    fn finish_main_result(&mut self, mut res: VmResult<Value>) -> VmResult<Value> {
        if let Err(ref e) = res {
            if e.starts_with("\x00EXIT:") {
                res = Ok(Value::from_i48_unchecked(self.requested_exit.unwrap_or(0) as i64));
            }
        }
        let fast_exit = self.skip_exit_gc
            && !self.heap.has_any_destroy
            && self.end_ids.is_empty()
            && self.tied_scalars.is_empty()
            && self.tied_arrays.is_empty()
            && self.tied_hashes.is_empty()
            && self.tied_handles.is_empty()
            && self.pending_inplace.is_empty()
            && self.dbm_stores.is_empty();
        if !fast_exit {
            self.finish_run_source_cold(&mut res);
        }
        let res = res.map(|_| Value::UNDEF);
        if self.is_forked_child {
            self.heap.flush_all_io();
            crate::platform::os_flush_stdio();
            let code = match &res {
                Ok(_) => self.requested_exit.unwrap_or(0),
                Err(e) => {
                    let msg = if e.ends_with('\n') {
                        e.clone()
                    } else {
                        format!("{}\n", e)
                    };
                    let _ = self.write_stderr(msg.as_bytes());
                    self.requested_exit.unwrap_or(255)
                }
            };
            std::process::exit(code);
        }
        // Flush stdout
        if self.capture_stdout.is_none() {
            let _ = std::io::stdout().flush();
        }
        res
    }

    #[cold]
    #[inline(never)]
    fn finish_run_source_cold(&mut self, res: &mut VmResult<Value>) {
        // Drain leftover list_buf & cached split array entries before pre-END cycle sweep
        if let Some(aid) = self.cached_split_arr.take() {
            self.heap.release_id(aid);
        }
        for v in self.list_buf.drain(..) {
            self.heap.release(v);
        }
        // Reclaim any remaining cyclic garbage before END blocks run
        if !self.heap.pending_destroys.is_empty() {
            self.drain_destroys();
        }
        if self.heap.purple_len() > 0 || !self.heap.pending_destroys.is_empty() {
            for _ in 0..8 {
                if self.heap.collect_cycles() == 0 && self.heap.pending_destroys.is_empty() {
                    break;
                }
                self.drain_destroys();
            }
        }
        // Run END blocks in LIFO order
        let ends = std::mem::take(&mut self.end_ids);
        if !ends.is_empty() {
            self.set_global_phase("END");
            if let Some(code) = self.requested_exit {
                self.set_global_scalar(SymId::MAIN, SymId::CHILD_ERR, Value::from_i48_unchecked(code as i64));
            }
            let pre_end_ce = self.get_global_scalar(SymId::MAIN, SymId::CHILD_ERR).to_i64(&self.heap);
            for eid in ends.into_iter().rev() {
                let _ = self.exec_func(eid, Vec::new(), Vec::new(), Context::Void);
            }
            let post_end_ce = self.get_global_scalar(SymId::MAIN, SymId::CHILD_ERR).to_i64(&self.heap);
            if post_end_ce != pre_end_ce {
                self.requested_exit = Some((post_end_ce & 0xff) as i32);
            }
        }
        if !self.heap.pending_destroys.is_empty() {
            self.drain_destroys();
        }
        if self.heap.purple_len() > 0 || !self.heap.pending_destroys.is_empty() {
            for _ in 0..8 {
                if self.heap.collect_cycles() == 0 && self.heap.pending_destroys.is_empty() {
                    break;
                }
                self.drain_destroys();
            }
        }
        if let Ok(v) = *res {
            if v.is_heap() {
                self.heap.release(v);
            }
        }
        if let Some(obj) = self.pending_die_obj.take() {
            self.heap.release(obj);
        }
        self.run_global_destruct();
    }

    #[cold]
    #[inline(never)]
    pub fn check_syntax(&mut self, source: &str, file_name: &str, warnings: bool) -> Result<(), String> {
        let warn_on = warnings
            || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        let compiled = {
            let prog = Parser::parse_source(source)?;
            let mut compiler = Compiler::new(&mut self.interner, file_name);
            compiler.set_initial_pragmas(
                self.initial_current_sub,
                self.initial_bitwise,
                self.initial_mro_c3,
            );
            compiler.compile_program_with_warnings(&prog, SymId::MAIN, warn_on)?
        };
        for w in &compiled.compile_warnings {
            let _ = self.write_stderr(w.as_bytes());
        }
        let check_ids = compiled.check_ids.clone();
        let offset = self.subs.len() as u32;
        let _ = self.install_compiled_program(compiled, SymId::MAIN, file_name, Some(source), true, false)?;
        for &cid in check_ids.iter().rev() {
            let _ = self.exec_func(cid + offset, Vec::new(), Vec::new(), Context::Void)?;
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn validate_typed_field_checks(
        &mut self,
        checks: &[(String, String, String, u32, usize)],
        file_name: &str,
    ) -> VmResult<()> {
        let fields_sym = self.interner.intern("FIELDS");
        for (cls, var_name, field_key, line, _) in checks {
            let pkg_sym = self.interner.intern(cls);
            if let Some(hid) = self.get_global_hash_opt(pkg_sym, fields_sym) {
                let exists = match self.heap.get(hid) {
                    Some(HeapObj::Hash(m)) => m.get_str(field_key).is_some(),
                    _ => true,
                };
                if !exists {
                    return Err(format!(
                        "No such class field \"{}\" in variable ${} of type {} at {} line {}.\n",
                        field_key, var_name, cls, file_name, line
                    ));
                }
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn validate_typed_my_classes_at(
        &mut self,
        classes: &[(String, String, u32, usize)],
        target_begin_idx: Option<usize>,
        fallback_pkg: SymId,
        file_only_sub_counts: &FxHashMap<SymId, usize>,
    ) -> VmResult<()> {
        for (raw_cls, cur_pkg_str, line, bidx) in classes {
            if let Some(tb) = target_begin_idx {
                if *bidx != tb {
                    continue;
                }
            }
            let mut cls = raw_cls.as_str();
            if cls == "__PACKAGE__" {
                continue;
            }
            let cur_pkg = if cur_pkg_str == "main" {
                fallback_pkg
            } else {
                self.interner.intern(cur_pkg_str)
            };
            // Check constant sub alias like `use constant MyClass => 'Foo::Bar'`
            let mut resolved_owned: Option<String> = None;
            if !cls.ends_with("::") {
                let csym = self.interner.intern(cls);
                if self.const_subs.contains(&(cur_pkg, csym)) {
                    if let Some(cv) = self.find_sub_in_pkg(cur_pkg, csym) {
                        self.heap.retain(cv);
                        if let Ok(val) = self.call_value(cv, Vec::new(), Context::Scalar) {
                            resolved_owned = Some(val.to_perl_string(&self.heap, &self.interner).into_owned());
                            self.heap.release(val);
                        }
                    }
                }
            }
            if let Some(ref r) = resolved_owned {
                cls = r.as_str();
            }
            let norm = cls.trim_end_matches("::");
            if norm.is_empty() || norm == "main" || norm == "UNIVERSAL" {
                continue;
            }
            let csym = self.interner.intern(norm);
            let prefix = format!("{}::", norm);
            let matching_entries = self
                .stashes
                .keys()
                .filter(|&&(p, _)| p == csym || self.interner.resolve(p).starts_with(&prefix))
                .count();
            let file_only_cnt = file_only_sub_counts.get(&csym).copied().unwrap_or(0);
            let exists_in_stash = matching_entries > file_only_cnt;
            if !exists_in_stash {
                return Err(format!(
                    "No such class {} at {} line {}.\n",
                    cls,
                    self.current_file(),
                    line
                ));
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn populate_debug_source_lines(&mut self, name: &str, source: &str, is_eval: bool) {
        let sym_name = format!("_<{}", name);
        let sym = self.interner.intern(&sym_name);
        let aid = self.get_global_array(SymId::MAIN, sym);
        let mut lines: Vec<Value> = Vec::new();
        lines.push(Value::UNDEF);
        let mut cur_file_override: Option<(String, usize)> = None;
        if is_eval {
            for line in source.split('\n') {
                let mut s = line.to_owned();
                s.push('\n');
                if let Some((f_override, lnum)) = parse_hash_line_directive(line) {
                    cur_file_override = Some((f_override, lnum));
                    lines.push(self.heap.alloc_str(s));
                    continue;
                }
                if let Some((ref fname, ref mut lnum)) = cur_file_override {
                    let fsym_name = format!("_<{}", fname);
                    let fsym = self.interner.intern(&fsym_name);
                    let faid = self.get_global_array(SymId::MAIN, fsym);
                    let sv = self.heap.alloc_str(s.clone());
                    if let Some(HeapObj::Array(farr)) = self.heap.get_mut(faid) {
                        if farr.len() <= *lnum {
                            farr.resize(*lnum + 1, Value::UNDEF);
                        }
                        let old = std::mem::replace(&mut farr[*lnum], sv);
                        if old.is_heap() {
                            self.heap.release(old);
                        }
                    } else {
                        self.heap.release(sv);
                    }
                    *lnum += 1;
                }
                lines.push(self.heap.alloc_str(s));
            }
            if source.ends_with('\n') {
                // `split('\n')` already added a trailing `""` -> `"\n"`, which is the `\n` line; append `";"`
                lines.push(self.heap.alloc_str(";".to_owned()));
            } else {
                lines.push(self.heap.alloc_str("\n".to_owned()));
                lines.push(self.heap.alloc_str(";".to_owned()));
            }
        } else {
            for line in source.split_inclusive('\n') {
                lines.push(self.heap.alloc_str(line.to_owned()));
            }
        }
        if let Some(HeapObj::Array(arr)) = self.heap.get_mut(aid) {
            let old = std::mem::replace(arr, lines);
            for v in old {
                self.heap.release(v);
            }
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn resolve_inc_override_filename(&self, file_name: &str) -> Option<String> {
        if file_name.starts_with('<') || file_name.starts_with("(eval") {
            return None;
        }
        let hid = self.get_global_hash_opt(SymId::MAIN, SymId::INC)?;
        let val = match self.heap.get(hid)? {
            HeapObj::Hash(m) => m.get_str(file_name)?,
            _ => return None,
        };
        if !val.is_defined(&self.heap) {
            return None;
        }
        // Only treat plain string values in %INC as custom __FILE__ overrides (not coderefs/objects/etc.).
        let is_plain_str = val.is_small_str()
            || val
                .as_heap()
                .and_then(|id| self.heap.get(id))
                .is_some_and(|o| matches!(o, HeapObj::Str(_)));
        if !is_plain_str {
            return None;
        }
        let s = val.to_perl_string(&self.heap, &self.interner);
        if s.is_empty() || s.starts_with("<native:") || s.starts_with("<pragma:") || s.as_ref() == file_name {
            return None;
        }
        Some(s.into_owned())
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn mark_inc_failed_for_file(&mut self, file_name: &str) {
        if file_name.starts_with('<') || file_name.starts_with("(eval") {
            return;
        }
        let Some(hid) = self.get_global_hash_opt(SymId::MAIN, SymId::INC) else {
            return;
        };
        let matching_key: Option<String> = match self.heap.get(hid) {
            Some(HeapObj::Hash(m)) => {
                if m.contains_key(file_name) {
                    Some(file_name.to_owned())
                } else {
                    let mut found = None;
                    m.for_each_str_entry(|k, v| {
                        if found.is_none()
                            && v.is_defined(&self.heap)
                            && v.to_perl_string(&self.heap, &self.interner).as_ref() == file_name
                        {
                            found = Some(k.to_owned());
                        }
                    });
                    found
                }
            }
            _ => None,
        };
        if let Some(k) = matching_key {
            self.set_inc(&k, Value::UNDEF);
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn is_inc_failed(&self, key: &str) -> bool {
        if let Some(hid) = self.get_global_hash_opt(SymId::MAIN, SymId::INC) {
            if let Some(HeapObj::Hash(m)) = self.heap.get(hid) {
                return m.get_str(key).is_some_and(|v| !v.is_defined(&self.heap));
            }
        }
        false
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    pub fn run_source_in_file(&mut self, source: &str, file_name: &str, pkg: SymId) -> VmResult<Value> {
        let override_name = if file_name != "-e"
            && !file_name.starts_with('<')
            && !file_name.starts_with("(eval")
            && self.get_global_hash_opt(SymId::MAIN, SymId::INC).is_some()
        {
            self.resolve_inc_override_filename(file_name)
        } else {
            None
        };
        let eff_file = override_name.as_deref().unwrap_or(file_name);
        if !file_name.starts_with('<') && !file_name.starts_with("(eval") && self.has_inc(file_name) {
            let empty = Value::from_small_str("").unwrap();
            self.heap.cell_set(self.eval_err_cell, empty);
        }
        let debug_flags = self
            .interner
            .get("^P")
            .map(|p_sym| self.get_global_scalar(SymId::MAIN, p_sym).to_i64(&self.heap))
            .unwrap_or(0);
        if (debug_flags & (0x02 | 0x20 | 0x400 | 0x800 | 0x1000)) != 0 && !eff_file.starts_with('<') {
            self.populate_debug_source_lines(eff_file, source, false);
        }
        let warn_on = self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        let compiled = {
            let prog = match Parser::parse_source_partial(source) {
                Ok(p) => p,
                Err((err, partial_stmts)) => {
                    let res = self.handle_parse_error_with_begins(err, partial_stmts, eff_file, pkg, warn_on);
                    if res.is_err() {
                        self.mark_inc_failed_for_file(file_name);
                    }
                    return res;
                }
            };
            let mut compiler = Compiler::new(&mut self.interner, eff_file);
            compiler.set_initial_pragmas(
                self.initial_current_sub,
                self.initial_bitwise,
                self.initial_mro_c3,
            );
            match compiler.compile_program_with_warnings(&prog, pkg, warn_on) {
                Ok(c) => c,
                Err(e) => {
                    self.mark_inc_failed_for_file(file_name);
                    return Err(e);
                }
            }
        };
        let res = self.exec_compiled_in_file(compiled, source, eff_file, pkg);
        if res.is_err() {
            self.mark_inc_failed_for_file(file_name);
        }
        res
    }

    #[inline]
    fn exec_compiled_in_file(
        &mut self,
        compiled: crate::compiler::CompiledProgram,
        source: &str,
        file_name: &str,
        pkg: SymId,
    ) -> VmResult<Value> {
        for w in &compiled.compile_warnings {
            let _ = self.write_stderr(w.as_bytes());
        }

        let (_, main_id) =
            self.install_compiled_program(compiled, pkg, file_name, Some(source), true, true)?;
        if self.require_compile_hints.is_some() {
            self.restore_require_compile_hints_before_run();
        }
        self.set_global_phase("RUN");

        let res = self.exec_func(main_id, Vec::new(), Vec::new(), Context::Scalar);
        if let Err(ref e) = res {
            if e.starts_with("\x00EXIT:") && self.frames.is_empty() {
                self.abort_pending_inplace();
                return Ok(Value::from_i48_unchecked(self.requested_exit.unwrap_or(0) as i64));
            }
            self.abort_pending_inplace();
            if self.frames.is_empty() && !self.tied_handles.is_empty() && self.capture_stderr.is_none() {
                let err_msg = e.clone();
                if self.try_write_tied_stderr(err_msg.as_bytes())? {
                    let code = self.die_exit_code();
                    self.requested_exit = Some(code);
                    return Ok(Value::from_i48_unchecked(code as i64));
                }
            }
        } else {
            self.commit_pending_inplace();
        }
        res
    }

    pub fn compile_eval_str(&mut self, code: &str, pkg: SymId) -> VmResult<u32> {
        self.compile_eval_str_with_env(code, pkg, &[])
    }

    #[cold]
    #[inline(never)]
    pub fn compile_eval_str_with_env(
        &mut self,
        code: &str,
        pkg: SymId,
        eval_env: &[(crate::ast::VarSigil, String)],
    ) -> VmResult<u32> {
        self.compile_eval_str_with_env_utf8(code, pkg, eval_env, false)
    }

    #[cold]
    #[inline(never)]
    pub fn compile_eval_str_with_env_utf8(
        &mut self,
        code: &str,
        pkg: SymId,
        eval_env: &[(crate::ast::VarSigil, String)],
        utf8_mode: bool,
    ) -> VmResult<u32> {
        self.compile_eval_str_with_env_utf8_ctx(code, pkg, eval_env, utf8_mode, Context::List)
    }

    #[cold]
    #[inline(never)]
    pub fn compile_eval_str_with_env_utf8_ctx(
        &mut self,
        code: &str,
        pkg: SymId,
        eval_env: &[(crate::ast::VarSigil, String)],
        utf8_mode: bool,
        eval_ctx: Context,
    ) -> VmResult<u32> {
        let mut extra_subs = Vec::new();
        for (&(spkg, sname), &gid) in &self.stashes {
            if matches!(self.heap.get(gid), Some(HeapObj::Glob(g)) if g.code.is_some()) {
                let s = self.interner.resolve(sname);
                if !code.contains(s) {
                    continue;
                }
                if spkg == pkg || spkg == SymId::MAIN {
                    extra_subs.push(s.to_owned());
                }
                let p = self.interner.resolve(spkg);
                if code.contains(p) {
                    extra_subs.push(format!("{}::{}", p, s));
                }
            }
        }
        self.eval_seq += 1;
        let eval_name = format!("(eval {})", self.eval_seq);
        let warn_flag = self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        let caller_wmask = self.caller_warnings_mask(0);
        let existing_protos: Vec<(SymId, SymId, String)> = if self.sub_proto_cache.is_empty() {
            Vec::new()
        } else {
            self.sub_proto_cache
                .iter()
                .filter(|(&(_, s), _)| code.contains(self.interner.resolve(s)))
                .map(|(&(p, s), pr)| (p, s, pr.clone()))
                .collect()
        };
        let compiled = {
            let prog = match Parser::parse_source_with_subs_utf8(code, &extra_subs, utf8_mode) {
                Ok(p) => p,
                Err(e) => {
                    if code.contains("sub ") {
                        self.compile_partial_eval_subs(code, pkg, &eval_name, warn_flag || (caller_wmask & !warn_flags::SPECIAL_BITS) != 0, caller_wmask);
                    }
                    if let Some(rest) = e.strip_prefix("\x01LEXWARN:") {
                        if let Some((meta, err_msg)) = rest.split_once('\x01') {
                            if let Some((lstr, wmsg)) = meta.split_once(':') {
                                let _ = self.emit_runtime_warning(format!(
                                    "{wmsg} at {eval_name} line {lstr}.\n"
                                ));
                            }
                            return Err(err_msg.replace(" at - line ", &format!(" at {eval_name} line ")));
                        }
                    }
                    return Err(e.replace(" at - line ", &format!(" at {eval_name} line ")));
                }
            };
            let mut compiler = Compiler::new(&mut self.interner, &eval_name);
            compiler.set_initial_pragmas(
                self.initial_current_sub,
                self.initial_bitwise,
                self.initial_mro_c3,
            );
            compiler.set_initial_warnings(warn_flag || (caller_wmask & !warn_flags::SPECIAL_BITS) != 0, caller_wmask);
            if !existing_protos.is_empty() {
                compiler.set_initial_sub_protos(existing_protos);
            }
            compiler.compile_eval_program_with_env_ctx(&prog, pkg, eval_env, eval_ctx)?
        };
        for w in &compiled.compile_warnings {
            let _ = self.emit_runtime_warning(w.clone());
        }
        let (_, main_id) = self.install_compiled_program(compiled, pkg, &eval_name, None, false, false)?;
        Ok(main_id)
    }

    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    fn install_compiled_program(
        &mut self,
        mut compiled: crate::compiler::CompiledProgram,
        pkg: SymId,
        file_name: &str,
        source_for_data: Option<&str>,
        is_main: bool,
        run_check_init: bool,
    ) -> VmResult<(u32, u32)> {
        let offset = self.subs.len() as u32;
        let mut new_subs = std::mem::take(&mut compiled.subs);
        for sub in &mut new_subs {
            if sub.uses_match_vars {
                self.uses_match_vars = true;
            }
            sub.id += offset;
            for p in &mut sub.sub_protos {
                *p += offset;
            }
            sub.const_str_vals.reserve(sub.const_strs.len());
            for s in &sub.const_strs {
                let v = if let Some(ss) = Value::from_small_str(s) {
                    ss
                } else {
                    let id = self.heap.alloc(HeapObj::Str(s.clone()));
                    self.heap.retain_id(id);
                    Value::from_heap(id)
                };
                sub.const_str_vals.push(v);
            }
            sub.detect_leaf_method();
            if sub_may_write_arg_lvalue(sub) {
                self.has_arg_lvalue_writer = true;
            }
        }
        if offset == 0 {
            self.subs = new_subs;
        } else {
            self.subs.reserve(new_subs.len());
            self.subs.extend(new_subs);
        }
        let has_live_hints = !self.hint_snapshots.is_empty()
            || self.interner.get("^H").is_some_and(|s| self.stashes.contains_key(&(SymId::MAIN, s)));
        let has_cold = !compiled.utf8_const_strs.is_empty()
            || !compiled.typed_my_classes.is_empty()
            || !compiled.typed_field_checks.is_empty()
            || compiled.data_section.is_some()
            || !compiled.begin_ids.is_empty()
            || compiled.num_hint_slots > 1
            || compiled.hint_events.len() > 1
            || (compiled.num_hint_slots > 0 && has_live_hints)
            || !compiled.mentioned_globals.is_empty()
            || !compiled.end_ids.is_empty()
            || (run_check_init && (!compiled.check_ids.is_empty() || !compiled.init_ids.is_empty()));
        if !has_cold {
            for &(spkg, sname, fid, _, sline) in &compiled.named_subs {
                if fid == u32::MAX {
                    self.declare_perl_sub_stub(spkg, sname);
                } else {
                    self.set_perl_sub_at(spkg, sname, fid + offset, sline);
                }
            }
            return Ok((offset, compiled.main_id + offset));
        }
        let main_id = compiled.main_id + offset;
        self.install_compiled_program_cold(compiled, offset, pkg, file_name, source_for_data, is_main, run_check_init)?;
        Ok((offset, main_id))
    }

    #[cold]
    #[inline(never)]
    fn install_compiled_program_cold(
        &mut self,
        compiled: crate::compiler::CompiledProgram,
        offset: u32,
        pkg: SymId,
        file_name: &str,
        source_for_data: Option<&str>,
        is_main: bool,
        run_check_init: bool,
    ) -> VmResult<()> {
        for (sub_id, str_idx) in compiled.utf8_const_strs {
            let fidx = (sub_id + offset) as usize;
            let s = self.sub_at(fidx).const_strs[str_idx as usize].clone();
            let old = self.subs[fidx].const_str_vals[str_idx as usize];
            let id = self.heap.alloc(HeapObj::Str(s));
            self.heap.retain_id(id);
            let v = Value::from_heap(id);
            self.subs[fidx].const_str_vals[str_idx as usize] = v;
            if old.is_heap() {
                self.heap.release(old);
            }
            crate::stdlib::mark_utf8_str_val(self, v);
        }
        let mut file_only_sub_counts: FxHashMap<SymId, usize> = FxHashMap::default();
        let check_typed = !compiled.typed_my_classes.is_empty();
        let pre_existing_pkgs: FxHashSet<SymId> = if check_typed {
            self.stashes.keys().map(|&(p, _)| p).collect()
        } else {
            FxHashSet::default()
        };
        let named_subs = compiled.named_subs;
        for &(spkg, sname, fid, bidx, sline) in &named_subs {
            if bidx == 0 {
                if fid == u32::MAX {
                    self.declare_perl_sub_stub(spkg, sname);
                } else {
                    self.set_perl_sub_at(spkg, sname, fid + offset, sline);
                }
                if check_typed && !pre_existing_pkgs.contains(&spkg) {
                    *file_only_sub_counts.entry(spkg).or_insert(0) += 1;
                }
            }
        }
        if let (Some(source), Some(data)) = (source_for_data, compiled.data_section) {
            let full = source.as_bytes().to_vec();
            let pos = full.len().saturating_sub(data.len()) as u64;
            let io_id = self.heap.alloc(HeapObj::Io(Box::new(IoObj::from_in_memory_read_at(full, pos))));
            self.data_io = Some(io_id);
            self.set_glob_io(compiled.data_pkg, SymId::DATA, io_id);
        }
        if check_typed {
            self.validate_typed_my_classes_at(&compiled.typed_my_classes, Some(0), pkg, &file_only_sub_counts)?;
        }
        let hint_base = self.hint_snapshots.len() as u32;
        self.hint_snapshots.resize_with(
            self.hint_snapshots.len() + compiled.num_hint_slots as usize,
            || (0, Vec::new()),
        );
        for sub in &mut self.subs[offset as usize..] {
            for (_, slot) in &mut sub.hint_ranges {
                *slot += hint_base;
            }
        }
        let num_begins = compiled.begin_ids.len();
        if num_begins > 0 || !compiled.hint_events.is_empty() {
            let mut scope_stack: Vec<(i64, Vec<(String, Value)>)> = Vec::new();
            let mut ran_begins = false;
            for ev in compiled.hint_events {
                match ev {
                    crate::bytecode::CompileHintEvent::PushScope => {
                        scope_stack.push(self.snapshot_live_hints());
                    }
                    crate::bytecode::CompileHintEvent::PopScope => {
                        if let Some(saved) = scope_stack.pop() {
                            self.restore_and_release_live_hints(saved);
                        }
                    }
                    crate::bytecode::CompileHintEvent::Snapshot(slot) => {
                        let snap = self.snapshot_live_hints();
                        self.set_hint_snapshot((hint_base + slot) as usize, snap);
                    }
                    crate::bytecode::CompileHintEvent::RunBegin(i) => {
                        if is_main && !ran_begins {
                            self.set_global_phase("START");
                            ran_begins = true;
                        }
                        let bid = compiled.begin_ids[i];
                        let prev_bpc = self.current_begin_pc;
                        if let Some(&(sub_id, pc)) = compiled.begin_pcs.get(i) {
                            self.current_begin_pc = Some((sub_id + offset, pc, bid + offset));
                        }
                        let wb_sym = self.interner.intern("^WARNING_BITS");
                        let prev_wb = self.get_global_scalar(SymId::MAIN, wb_sym);
                        let begin_fid = bid + offset;
                        let begin_upvals: Vec<GcId> = if !self.eval_begin_upvals.is_empty()
                            && !self.sub_at(begin_fid as usize).upvalues.is_empty()
                        {
                            self.subs[begin_fid as usize]
                                .upvalues
                                .iter()
                                .filter_map(|d| {
                                    let uid = self.eval_begin_upvals.get(d.index as usize).copied()?;
                                    self.heap.retain_id(uid);
                                    Some(uid)
                                })
                                .collect()
                        } else {
                            Vec::new()
                        };
                        let bres = self.exec_func(begin_fid, Vec::new(), begin_upvals, Context::Void);
                        let after_wb = self.get_global_scalar(SymId::MAIN, wb_sym);
                        if after_wb != prev_wb && after_wb.is_defined(&self.heap) {
                            if let Some((parent_sid, _bpc, _)) = self.current_begin_pc {
                                let wb_str = after_wb.to_perl_string(&self.heap, &self.interner);
                                let clear_all = wb_str.is_empty() || wb_str.bytes().all(|b| b == 0);
                                if clear_all {
                                    if let Some(psub) = self.subs.get_mut(parent_sid as usize) {
                                        psub.warnings_mask &= warn_flags::SPECIAL_BITS;
                                        psub.uses_warnings = false;
                                        for op in &mut psub.ops {
                                            if let Op::SetWarnings { mask } = op {
                                                *mask &= warn_flags::SPECIAL_BITS;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        self.current_begin_pc = prev_bpc;
                        bres?;
                        for &(spkg, sname, fid, bidx, sline) in &named_subs {
                            if bidx == i + 1 {
                                if fid == u32::MAX {
                                    self.declare_perl_sub_stub(spkg, sname);
                                } else {
                                    self.set_perl_sub_at(spkg, sname, fid + offset, sline);
                                }
                                if check_typed && !pre_existing_pkgs.contains(&spkg) {
                                    *file_only_sub_counts.entry(spkg).or_insert(0) += 1;
                                }
                            }
                        }
                        if check_typed {
                            self.validate_typed_my_classes_at(&compiled.typed_my_classes, Some(i + 1), pkg, &file_only_sub_counts)?;
                        }
                    }
                }
            }
            for saved in scope_stack {
                self.release_hint_snapshot(saved);
            }
            if is_main {
                self.clear_live_hints_only();
            }
        }
        for &(spkg, sname, fid, bidx, sline) in &named_subs {
            if bidx > num_begins {
                if fid == u32::MAX {
                    self.declare_perl_sub_stub(spkg, sname);
                } else {
                    self.set_perl_sub_at(spkg, sname, fid + offset, sline);
                }
            }
        }
        if check_typed {
            for (raw_cls, cur_pkg_str, line, bidx) in &compiled.typed_my_classes {
                if *bidx > num_begins {
                    self.validate_typed_my_classes_at(
                        &[(raw_cls.clone(), cur_pkg_str.clone(), *line, *bidx)],
                        None,
                        pkg,
                        &file_only_sub_counts,
                    )?;
                }
            }
        }
        if !compiled.typed_field_checks.is_empty() {
            let ef = if is_main {
                file_name.to_owned()
            } else {
                self.interner.resolve(self.sub_at((compiled.main_id + offset) as usize).file).to_owned()
            };
            self.validate_typed_field_checks(&compiled.typed_field_checks, &ef)?;
        }
        if run_check_init {
            for (gpkg, gname) in compiled.mentioned_globals {
                if gpkg != SymId::MAIN {
                    let s = self.interner.resolve(gname);
                    if gname == SymId::EMPTY || (!s.is_empty() && !s.starts_with("__perlrs_")) {
                        self.get_or_create_glob(gpkg, gname);
                    }
                }
            }
            for eid in compiled.end_ids {
                self.end_ids.push(eid + offset);
            }
            if !compiled.check_ids.is_empty() {
                self.set_global_phase("CHECK");
                for cid in compiled.check_ids.into_iter().rev() {
                    self.exec_func(cid + offset, Vec::new(), Vec::new(), Context::Void)?;
                }
            }
            if !compiled.init_ids.is_empty() {
                self.set_global_phase("INIT");
                for iid in compiled.init_ids {
                    self.exec_func(iid + offset, Vec::new(), Vec::new(), Context::Void)?;
                }
            }
        } else if !is_main {
            for eid in compiled.end_ids {
                self.end_ids.push(eid + offset);
            }
        }
        Ok(())
    }

    // =========================================================================
    // Stash & Symbol Table Helpers
    // =========================================================================

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    pub fn get_or_create_glob(&mut self, pkg: SymId, name: SymId) -> GcId {
        if let Some(&gid) = self.stashes.get(&(pkg, name)) {
            return gid;
        }
        let gid = self.heap.alloc(HeapObj::Glob(GlobObj {
            package: pkg,
            name,
            ..Default::default()
        }));
        self.stashes.insert((pkg, name), gid);
        self.pkg_gens.entry(pkg).or_insert(1);
        gid
    }

    fn ensure_global_scalar_cell(&mut self, pkg: SymId, name: SymId) -> GcId {
        if pkg == SymId::MAIN && name == SymId::EXEC_NAME && !self.exec_name_loaded {
            self.exec_name_loaded = true;
            if let Ok(exe) = std::env::current_exe() {
                let exe_s = self.heap.alloc_str(exe.to_string_lossy().into_owned());
                self.set_global_scalar(SymId::MAIN, SymId::EXEC_NAME, exe_s);
                self.heap.release(exe_s);
            }
        } else if pkg == SymId::MAIN && name == SymId::PERL_VER && !self.perl_ver_loaded {
            self.perl_ver_loaded = true;
            let ver = self.heap.alloc_str_slice("5.034001");
            self.set_global_scalar(SymId::MAIN, SymId::PERL_VER, ver);
            self.heap.release(ver);
        }
        let gid = self.get_or_create_glob(pkg, name);
        if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
            if let Some(cid) = g.scalar {
                return cid;
            }
        }
        let init_val = if pkg == SymId::MAIN {
            match name {
                SymId::LIST_SEP => Value::from_small_str(" ").unwrap(),
                SymId::PID => Value::from_i48_unchecked(crate::platform::process_id()),
                SymId::OSNAME => {
                    let osname = match std::env::consts::OS {
                        "macos" => "darwin",
                        "windows" => "MSWin32",
                        other => other,
                    };
                    Value::from_small_str(osname).unwrap_or_else(|| self.heap.alloc_str_slice(osname))
                }
                SymId::AUTOFLUSH => Value::ZERO,
                SymId::MINUS => Value::from_i48_unchecked(60),
                SymId::PERL_V => Value::from_small_str("\x05\x22\x01").unwrap(),
                SymId::WARNING_FLAG => Value::ZERO,
                _ => match self.interner.resolve(name) {
                    ";" => Value::from_small_str("\x1c").unwrap(),
                    "^A" => Value::from_small_str("").unwrap(),
                    "^" => self.heap.alloc_str_slice("STDOUT_TOP"),
                    "~" => Value::from_small_str("STDOUT").unwrap(),
                    "=" => Value::from_i48_unchecked(60),
                    "%" => Value::ZERO,
                    "^P" | "^TAINT" | "^UNICODE" => Value::ZERO,
                    "^SAFE_LOCALES" => Value::ONE,
                    _ => Value::UNDEF,
                },
            }
        } else {
            Value::UNDEF
        };
        let cid = self.heap.alloc_cell(init_val);
        if init_val.is_heap() {
            self.heap.release(init_val);
        }
        if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
            g.scalar = Some(cid);
        }
        cid
    }

    pub fn bump_isa_epoch(&mut self) {
        self.isa_epoch += 1;
        for v in self.pkg_gens.values_mut() {
            *v = v.saturating_add(1);
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    pub fn bump_pkg_gen(&mut self, pkg: SymId) {
        self.isa_epoch += 1;
        let e = self.pkg_gens.entry(pkg).or_insert(1);
        *e = e.saturating_add(1);
    }

    pub fn get_pkg_gen(&self, pkg: SymId) -> u64 {
        if let Some(&g) = self.pkg_gens.get(&pkg) {
            g
        } else if pkg == SymId::MAIN || pkg == SymId::UNIVERSAL {
            1
        } else {
            0
        }
    }

    pub fn get_global_scalar(&self, pkg: SymId, name: SymId) -> Value {
        if let Some(&gid) = self.stashes.get(&(pkg, name)) {
            if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
                if let Some(cell_id) = g.scalar {
                    if matches!(self.heap.get(cell_id), Some(HeapObj::Glob(_))) {
                        return Value::from_heap(cell_id);
                    }
                    return self.heap.cell_get(cell_id);
                }
            }
        }
        if pkg == SymId::MAIN {
            match name {
                SymId::LIST_SEP => return Value::from_small_str(" ").unwrap(),
                SymId::PID => return Value::from_i48_unchecked(crate::platform::process_id()),
                SymId::OSNAME => {
                    let osname = match std::env::consts::OS {
                        "macos" => "darwin",
                        "windows" => "MSWin32",
                        other => other,
                    };
                    if let Some(v) = Value::from_small_str(osname) {
                        return v;
                    }
                }
                SymId::AUTOFLUSH => return Value::ZERO,
                SymId::MINUS => return Value::from_i48_unchecked(60),
                SymId::PERL_V => return Value::from_small_str("\x05\x22\x01").unwrap(),
                SymId::WARNING_FLAG => return Value::ZERO,
                _ => match self.interner.resolve(name) {
                    ";" => return Value::from_small_str("\x1c").unwrap(),
                    "~" => return Value::from_small_str("STDOUT").unwrap(),
                    "=" => return Value::from_i48_unchecked(60),
                    "%" => return Value::ZERO,
                    "^P" | "^TAINT" | "^UNICODE" => return Value::ZERO,
                    "^SAFE_LOCALES" => return Value::ONE,
                    _ => {}
                },
            }
        }
        Value::UNDEF
    }

    pub fn get_global_scalar_str(&self, pkg: SymId, name: SymId) -> String {
        self.get_global_scalar(pkg, name)
            .to_perl_string(&self.heap, &self.interner)
            .into_owned()
    }

    fn validate_irs(&self, v: Value) -> VmResult<()> {
        if let Some(id) = v.as_heap() {
            match self.heap.get(id) {
                Some(HeapObj::Ref(tid)) => match self.heap.get(*tid) {
                    Some(HeapObj::ScalarCell(inner)) => {
                        if let Some(inner_id) = inner.as_heap() {
                            if matches!(self.heap.get(inner_id), Some(HeapObj::Ref(_)) | Some(HeapObj::WeakRef(_, _))) {
                                return Err("Setting $/ to a REF reference is forbidden".to_owned());
                            }
                            if matches!(self.heap.get(inner_id), Some(HeapObj::Regex(_))) {
                                return Err("Setting $/ to a REGEXP reference is forbidden".to_owned());
                            }
                            if matches!(self.heap.get(inner_id), Some(HeapObj::Glob(_)) | Some(HeapObj::Io(_))) {
                                return Err("Setting $/ to a GLOB reference is forbidden".to_owned());
                            }
                        }
                        let n = inner.to_i64(&self.heap);
                        if n == 0 {
                            return Err("Setting $/ to a reference to zero is forbidden".to_owned());
                        }
                        if n < 0 {
                            return Err("Setting $/ to a reference to a negative integer is forbidden".to_owned());
                        }
                    }
                    Some(HeapObj::Array(_)) => return Err("Setting $/ to an ARRAY reference is forbidden".to_owned()),
                    Some(HeapObj::Hash(_)) => return Err("Setting $/ to a HASH reference is forbidden".to_owned()),
                    Some(HeapObj::Regex(_)) => return Err("Setting $/ to a REGEXP reference is forbidden".to_owned()),
                    Some(HeapObj::Glob(_)) | Some(HeapObj::Io(_)) => return Err("Setting $/ to a GLOB reference is forbidden".to_owned()),
                    Some(HeapObj::Ref(_)) | Some(HeapObj::WeakRef(_, _)) => return Err("Setting $/ to a REF reference is forbidden".to_owned()),
                    _ => {}
                },
                Some(HeapObj::Regex(_)) => return Err("Setting $/ to a REGEXP reference is forbidden".to_owned()),
                _ => {}
            }
        }
        Ok(())
    }

    pub fn get_system_fd_max(&mut self) -> i32 {
        let sym = self.interner.intern("^F");
        if let Some(&gid) = self.stashes.get(&(SymId::MAIN, sym)) {
            if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
                if let Some(cid) = g.scalar {
                    let v = self.heap.cell_get(cid);
                    if v.is_defined(&self.heap) {
                        return v.to_i64(&self.heap) as i32;
                    }
                }
            }
        }
        2
    }

    pub fn set_global_scalar(&mut self, pkg: SymId, name: SymId, val: Value) {
        let gid = self.get_or_create_glob(pkg, name);
        let cell_opt = match self.heap.get(gid) {
            Some(HeapObj::Glob(g)) => g.scalar,
            _ => None,
        };
        if let Some(cell_id) = cell_opt {
            self.heap.cell_set(cell_id, val);
        } else {
            let cell_id = self.heap.alloc_cell(val);
            if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                g.scalar = Some(cell_id);
            }
        }
        if pkg == SymId::MAIN && name == SymId::CHILD_ERR {
            let native_sym = self.interner.intern("^CHILD_ERROR_NATIVE");
            let ngid = self.get_or_create_glob(SymId::MAIN, native_sym);
            let ncell = match self.heap.get(ngid) {
                Some(HeapObj::Glob(g)) => g.scalar,
                _ => None,
            };
            if let Some(cid) = ncell {
                self.heap.cell_set(cid, val);
            } else {
                let cid = self.heap.alloc_cell(val);
                if let Some(HeapObj::Glob(g)) = self.heap.get_mut(ngid) {
                    g.scalar = Some(cid);
                }
            }
        }
    }

    pub fn get_global_array(&mut self, pkg: SymId, name: SymId) -> GcId {
        if self.pending_match_vars.is_some()
            && pkg == SymId::MAIN
            && matches!(name, SymId::MINUS | SymId::PLUS)
        {
            self.flush_pending_match_vars();
        }
        let gid = self.get_or_create_glob(pkg, name);
        if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
            if let Some(aid) = g.array {
                if name == SymId::ISA {
                    self.isa_array_ids.insert(aid);
                    self.isa_array_mask |= 1u64 << (aid.0 & 63);
                    let pkgs = self.isa_array_pkgs.entry(aid).or_default();
                    if !pkgs.contains(&pkg) {
                        pkgs.push(pkg);
                    }
                }
                return aid;
            }
        }
        let aid = self.heap.alloc(HeapObj::Array(Vec::new()));
        if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
            g.array = Some(aid);
        }
        if name == SymId::ISA {
            self.isa_array_ids.insert(aid);
            self.isa_array_mask |= 1u64 << (aid.0 & 63);
            let pkgs = self.isa_array_pkgs.entry(aid).or_default();
            if !pkgs.contains(&pkg) {
                pkgs.push(pkg);
            }
        }
        aid
    }

    pub fn get_global_array_opt(&self, pkg: SymId, name: SymId) -> Option<GcId> {
        let &gid = self.stashes.get(&(pkg, name))?;
        match self.heap.get(gid)? {
            HeapObj::Glob(g) => g.array,
            _ => None,
        }
    }

    pub fn get_global_hash(&mut self, pkg: SymId, name: SymId) -> GcId {
        let gid = self.get_or_create_glob(pkg, name);
        let hid = match self.heap.get(gid).and_then(|o| match o {
            HeapObj::Glob(g) => g.hash,
            _ => None,
        }) {
            Some(h) => h,
            None => {
                let h = self.heap.alloc(HeapObj::Hash(PerlHash::new()));
                if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                    g.hash = Some(h);
                }
                h
            }
        };
        if name == SymId::EMPTY {
            let gen = self.heap.slot_gen(hid);
        self.stash_hashes.insert(hid, (pkg, gen));
            self.sync_stash_hash(pkg, hid);
        }
        if pkg == SymId::MAIN && name == SymId::PLUS {
            self.plus_hash_id = hid;
        } else if pkg == SymId::MAIN && name == SymId::MINUS {
            self.minus_hash_id = hid;
        }
        if pkg == SymId::MAIN && name == SymId::SIG {
            self.sig_hash_id = hid;
            if !self.sig_loaded {
                self.sig_loaded = true;
                const SIG_NAMES: &str = "ZERO HUP INT QUIT ILL TRAP ABRT EMT FPE KILL BUS SEGV SYS PIPE ALRM TERM URG STOP TSTP CONT CHLD TTIN TTOU IO XCPU XFSZ VTALRM PROF WINCH INFO USR1 USR2";
                if let Some(HeapObj::Hash(m)) = self.heap.get_mut(hid) {
                    for sn in SIG_NAMES.split(' ') {
                        if !m.contains_key(sn) {
                            m.insert(sn.to_owned(), Value::UNDEF);
                        }
                    }
                }
            }
        }
        if pkg == SymId::MAIN && name == SymId::ENV && !self.env_loaded {
            self.env_loaded = true;
            for (k, v) in std::env::vars() {
                let sv = self.heap.alloc_str(v);
                if let Some(HeapObj::Hash(m)) = self.heap.get_mut(hid) {
                    m.insert(k, sv);
                }
            }
        }
        if pkg == SymId::MAIN && name == SymId::OS_ERR {
            self.ensure_errno_hash_populated(hid);
        }
        hid
    }

    #[cold]
    #[inline(never)]
    fn ensure_errno_hash_populated(&mut self, hid: GcId) {
        self.os_err_hash_id = hid;
        let is_empty = match self.heap.get(hid) {
            Some(HeapObj::Hash(m)) => m.is_empty(),
            _ => false,
        };
        if is_empty {
            let _ = crate::stdlib::require_module(self, "Errno");
        }
        let cur_err = self.get_global_scalar(SymId::MAIN, SymId::OS_ERR).to_i64(&self.heap);
        let pairs = Self::errno_table();
        if let Some(HeapObj::Hash(m)) = self.heap.get_mut(hid) {
            for &(k, code) in pairs {
                let v = if cur_err == code { Value::from_i48_unchecked(code) } else { Value::ZERO };
                m.insert(k.to_owned(), v);
            }
        }
    }

    #[inline]
    pub fn refresh_errno_hash_if_needed(&mut self, hid: GcId) {
        if hid == self.os_err_hash_id {
            self.ensure_errno_hash_populated(hid);
        }
    }

    fn errno_table() -> &'static [(&'static str, i64)] {
        #[cfg(target_os = "macos")]
        {
            &[
                ("EPERM", 1), ("ENOENT", 2), ("ESRCH", 3), ("EINTR", 4), ("EIO", 5),
                ("ENXIO", 6), ("E2BIG", 7), ("ENOEXEC", 8), ("EBADF", 9), ("ECHILD", 10),
                ("ENOMEM", 12), ("EACCES", 13), ("EFAULT", 14), ("EBUSY", 16), ("EEXIST", 17),
                ("EXDEV", 18), ("ENODEV", 19), ("ENOTDIR", 20), ("EISDIR", 21), ("EINVAL", 22),
                ("ENFILE", 23), ("EMFILE", 24), ("ENOTTY", 25), ("EFBIG", 27), ("ENOSPC", 28),
                ("ESPIPE", 29), ("EROFS", 30), ("EMLINK", 31), ("EPIPE", 32), ("EDOM", 33),
                ("ERANGE", 34), ("EAGAIN", 35), ("EWOULDBLOCK", 35), ("EOPNOTSUPP", 102),
                ("EADDRINUSE", 48), ("EADDRNOTAVAIL", 49), ("ECONNRESET", 54), ("ETIMEDOUT", 60),
                ("ECONNREFUSED", 61), ("ELOOP", 62), ("ENAMETOOLONG", 63), ("ENOTEMPTY", 66),
                ("ENOSYS", 78),
            ]
        }
        #[cfg(not(target_os = "macos"))]
        {
            &[
                ("EPERM", 1), ("ENOENT", 2), ("ESRCH", 3), ("EINTR", 4), ("EIO", 5),
                ("ENXIO", 6), ("E2BIG", 7), ("ENOEXEC", 8), ("EBADF", 9), ("ECHILD", 10),
                ("EAGAIN", 11), ("EWOULDBLOCK", 11), ("ENOMEM", 12), ("EACCES", 13), ("EFAULT", 14),
                ("EBUSY", 16), ("EEXIST", 17), ("EXDEV", 18), ("ENODEV", 19), ("ENOTDIR", 20),
                ("EISDIR", 21), ("EINVAL", 22), ("ENFILE", 23), ("EMFILE", 24), ("ENOTTY", 25),
                ("EFBIG", 27), ("ENOSPC", 28), ("ESPIPE", 29), ("EROFS", 30), ("EMLINK", 31),
                ("EPIPE", 32), ("EDOM", 33), ("ERANGE", 34), ("ENAMETOOLONG", 36), ("ENOSYS", 38),
                ("ENOTEMPTY", 39), ("ELOOP", 40), ("EOPNOTSUPP", 95), ("EADDRINUSE", 98),
                ("EADDRNOTAVAIL", 99), ("ECONNRESET", 104), ("ETIMEDOUT", 110), ("ECONNREFUSED", 111),
            ]
        }
    }

    #[cold]
    #[inline(never)]
    fn read_errno_hash_entry(&self, key: &str) -> Value {
        let cur_err = self.get_global_scalar(SymId::MAIN, SymId::OS_ERR).to_i64(&self.heap);
        for &(k, code) in Self::errno_table() {
            if k == key {
                return if cur_err == code {
                    Value::from_i48_unchecked(code)
                } else {
                    Value::ZERO
                };
            }
        }
        Value::from_small_str("").unwrap()
    }

    #[cold]
    #[inline(never)]
    pub fn die_exit_code(&self) -> i32 {
        let bang = (self.get_global_scalar(SymId::MAIN, SymId::OS_ERR).to_i64(&self.heap) & 0xff) as i32;
        if bang != 0 {
            return bang;
        }
        let query = ((self.get_global_scalar(SymId::MAIN, SymId::CHILD_ERR).to_i64(&self.heap) >> 8) & 0xff) as i32;
        if query != 0 {
            return query;
        }
        255
    }

    pub fn sync_stash_hash(&mut self, pkg: SymId, hid: GcId) {
        let mut entries: Vec<(String, Value)> = Vec::new();
        let pkg_str = self.interner.resolve(pkg).to_owned();
        let pkg_prefix = format!("{}::", pkg_str);
        let mut child_pkgs: FxHashSet<String> = FxHashSet::default();
        let raw: Vec<(SymId, GcId)> = self
            .stashes
            .iter()
            .filter_map(|(&(spkg, sname), &sgid)| {
                if spkg == pkg && sname != SymId::EMPTY {
                    Some((sname, sgid))
                } else {
                    if spkg != pkg && spkg != SymId::MAIN {
                        let sp = self.interner.resolve(spkg);
                        if pkg == SymId::MAIN {
                            if let Some(top) = sp.split("::").next() {
                                if !top.is_empty() && top != "main" {
                                    child_pkgs.insert(top.to_owned());
                                }
                            }
                        } else if let Some(rest) = sp.strip_prefix(&pkg_prefix) {
                            if let Some(child) = rest.split("::").next() {
                                if !child.is_empty() {
                                    child_pkgs.insert(child.to_owned());
                                }
                            }
                        }
                    }
                    None
                }
            })
            .collect();
        let mut existing_keys: FxHashSet<String> = FxHashSet::default();
        for (sname, sgid) in raw {
            let key = self.interner.resolve(sname).to_owned();
            existing_keys.insert(key.clone());
            let is_pure_const_sub = self.const_subs.contains(&(pkg, sname))
                && matches!(
                    self.heap.get(sgid),
                    Some(HeapObj::Glob(g))
                        if g.scalar.is_none()
                            && g.array.is_none()
                            && g.hash.is_none()
                            && g.io.is_none()
                );
            if is_pure_const_sub {
                let cid = self.heap.alloc_cell(Value::ZERO);
                let rv = self.heap.alloc_ref(cid);
                self.heap.release_id(cid);
                entries.push((key, rv));
            } else {
                self.heap.retain_id(sgid);
                entries.push((key, Value::from_heap(sgid)));
            }
        }
        for cp in child_pkgs {
            let key = format!("{}::", cp);
            if !existing_keys.contains(&key) {
                let full_child = if pkg == SymId::MAIN {
                    cp
                } else {
                    format!("{}::{}", pkg_str, cp)
                };
                let csym = self.interner.intern(&full_child);
                let cgid = self.get_or_create_glob(csym, SymId::EMPTY);
                self.heap.retain_id(cgid);
                entries.push((key, Value::from_heap(cgid)));
            }
        }
        let mut to_release = Vec::new();
        if let Some(HeapObj::Hash(m)) = self.heap.get_mut(hid) {
            let old = std::mem::replace(m, PerlHash::new());
            to_release = old.into_values_vec();
            for (k, val) in entries {
                m.insert(k, val);
            }
        } else {
            for (_, val) in entries {
                self.heap.release(val);
            }
        }
        for v in to_release {
            self.heap.release(v);
        }
    }

    fn sync_sig_entry(&mut self, sig_name: &str, val: Value) -> VmResult<()> {
        if matches!(sig_name, "__WARN__" | "__DIE__") {
            if val.is_defined(&self.heap) {
                self.has_sig_handlers = true;
                self.qualify_sig_handler_in_hash(sig_name, val);
            }
            return Ok(());
        }
        if sig_name.starts_with("__") {
            let escaped = sig_name.replace('\0', "\\0");
            return Err(self.err_at_cur_parts("No such hook: ", &escaped, ""));
        }
        let Some(sig_num) = crate::platform::sig_name_to_num(sig_name) else {
            if val.is_defined(&self.heap) {
                let fidx = self.frames.len().saturating_sub(1);
                let warn_on = self
                    .frames
                    .get(fidx)
                    .map(|f| f.warnings_mask != 0)
                    .unwrap_or(false)
                    || self
                        .get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG)
                        .is_truthy(&self.heap);
                if warn_on {
                    let escaped = sig_name.replace('\0', "\\0");
                    let msg = self.err_at_cur_parts("No such signal: SIG", &escaped, "");
                    let _ = self.emit_runtime_warning(msg);
                }
            }
            return Ok(());
        };
        let eff_val = if val.is_defined(&self.heap) {
            self.qualify_sig_handler_in_hash(sig_name, val).unwrap_or(val)
        } else {
            val
        };
        let alias_opt = match sig_name {
            "IOT" => Some("ABRT"),
            "ABRT" => Some("IOT"),
            "CLD" => Some("CHLD"),
            "CHLD" => Some("CLD"),
            _ => None,
        };
        if let Some(alias) = alias_opt {
            if self.sig_hash_id != GcId(u32::MAX) {
                self.heap.retain(eff_val);
                if let Some(HeapObj::Hash(m)) = self.heap.get_mut(self.sig_hash_id) {
                    if let Some(old) = m.insert(alias.to_owned(), eff_val) {
                        self.heap.release(old);
                    }
                } else {
                    self.heap.release(eff_val);
                }
            }
        }
        if !eff_val.is_defined(&self.heap) {
            let _ = crate::platform::os_install_sig_handler(sig_num, false, true);
            return Ok(());
        }
        let is_closure = eff_val
            .as_heap()
            .and_then(|id| self.heap.get(id))
            .map(|o| matches!(o, HeapObj::Closure { .. }))
            .unwrap_or(false);
        if is_closure {
            self.has_sig_handlers = true;
            let _ = crate::platform::os_install_sig_handler(sig_num, false, false);
        } else {
            let s = eff_val.to_perl_string(&self.heap, &self.interner);
            if s == "IGNORE" {
                let _ = crate::platform::os_install_sig_handler(sig_num, true, false);
            } else if s == "DEFAULT" {
                let _ = crate::platform::os_install_sig_handler(sig_num, false, true);
            } else {
                self.has_sig_handlers = true;
                let _ = crate::platform::os_install_sig_handler(sig_num, false, false);
            }
        }
        Ok(())
    }

    pub fn dispatch_pending_signals(&mut self) -> VmResult<()> {
        let mask = crate::platform::take_pending_signals();
        if mask == 0 {
            return Ok(());
        }
        for sig in 1..64i32 {
            if (mask & (1u64 << sig)) != 0 {
                if let Some(name) = crate::platform::sig_num_to_name(sig) {
                    let handler = match self.heap.get(self.sig_hash_id) {
                        Some(HeapObj::Hash(m)) => m.get_str(name),
                        _ => None,
                    };
                    if let Some(h) = handler {
                        let is_special = !h.is_defined(&self.heap) || {
                            let is_clos = h
                                .as_heap()
                                .and_then(|id| self.heap.get(id))
                                .map(|o| matches!(o, HeapObj::Closure { .. }))
                                .unwrap_or(false);
                            if is_clos {
                                false
                            } else {
                                let s = h.to_perl_string(&self.heap, &self.interner);
                                s == "IGNORE" || s == "DEFAULT"
                            }
                        };
                        if !is_special {
                            let saved_errno = self.get_global_scalar(SymId::MAIN, SymId::OS_ERR);
                            self.heap.retain(saved_errno);
                            let sname = self.heap.alloc_str_slice(name);
                            let is_clos = h
                                .as_heap()
                                .and_then(|id| self.heap.get(id))
                                .map(|o| matches!(o, HeapObj::Closure { .. }))
                                .unwrap_or(false);
                            let res = if is_clos {
                                self.call_value(h, vec![sname], Context::Void)
                            } else {
                                let sub_name = h.to_perl_string(&self.heap, &self.interner).into_owned();
                                let (pkg, sym) = if let Some(pos) = sub_name.rfind("::") {
                                    (
                                        self.interner.intern(&sub_name[..pos]),
                                        self.interner.intern(&sub_name[pos + 2..]),
                                    )
                                } else {
                                    (SymId::MAIN, self.interner.intern(&sub_name))
                                };
                                self.call_named_sub(pkg, sym, vec![sname], Context::Void)
                            };
                            self.set_global_scalar(SymId::MAIN, SymId::OS_ERR, saved_errno);
                            self.heap.release(saved_errno);
                            let r = res?;
                            self.heap.release(r);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn get_global_hash_opt(&self, pkg: SymId, name: SymId) -> Option<GcId> {
        let &gid = self.stashes.get(&(pkg, name))?;
        match self.heap.get(gid)? {
            HeapObj::Glob(g) => g.hash,
            _ => None,
        }
    }

    pub fn set_glob_io(&mut self, pkg: SymId, name: SymId, io_id: GcId) {
        let gid = self.get_or_create_glob(pkg, name);
        self.heap.retain_id(io_id);
        let old = if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
            g.io.replace(io_id)
        } else {
            None
        };
        if let Some(o) = old {
            self.heap.release_id(o);
        }
    }

    pub fn reverse_deleted_array_slots(&mut self, aid: GcId, len: usize) {
        if let Some(old) = self.deleted_array_slots.remove(&aid) {
            if !old.is_empty() && len > 0 {
                let mut mirrored = FxHashSet::default();
                for idx in old {
                    if idx < len {
                        mirrored.insert(len - 1 - idx);
                    }
                }
                if !mirrored.is_empty() {
                    self.deleted_array_slots.insert(aid, mirrored);
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub fn exec_select1(&mut self, arg: Option<Value>) -> Value {
        let prev_ret = self.selected_fh_ret;
        let out = match prev_ret {
            None => self.heap.alloc_str_slice("main::STDOUT"),
            Some(v) => {
                if let Some(gid) = v.as_heap() {
                    if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
                        let (gpkg, gname) = (g.package, g.name);
                        let attached = self.stashes.get(&(gpkg, gname)) == Some(&gid)
                            && !self.anonymized_stashes.contains(&gpkg);
                        if attached {
                            let ps = self.interner.resolve(gpkg);
                            let ns = self.interner.resolve(gname);
                            self.heap.alloc_str(format!("{}::{}", ps, ns))
                        } else {
                            self.heap.retain_id(gid);
                            Value::from_heap(self.heap.alloc(HeapObj::Ref(gid)))
                        }
                    } else {
                        self.heap.retain(v);
                        v
                    }
                } else {
                    self.heap.retain(v);
                    v
                }
            }
        };
        if let Some(fh) = arg {
            let new_ret = if let Some(id) = fh.as_heap() {
                match self.heap.get(id) {
                    Some(HeapObj::Ref(_) | HeapObj::WeakRef(_, _) | HeapObj::Glob(_) | HeapObj::Io(_)) => {
                        self.heap.retain(fh);
                        Some(fh)
                    }
                    _ => {
                        let s = fh.to_perl_string(&self.heap, &self.interner).into_owned();
                        if !s.is_empty() {
                            let (pkg, sym) = if let Some(pos) = s.rfind("::") {
                                let p = &s[..pos];
                                let n = &s[pos + 2..];
                                (
                                    if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) },
                                    self.interner.intern(n),
                                )
                            } else if matches!(s.as_str(), "STDIN" | "STDOUT" | "STDERR" | "ARGV" | "ARGVOUT") {
                                (SymId::MAIN, self.interner.intern(&s))
                            } else {
                                (self.current_package(), self.interner.intern(&s))
                            };
                            let gid = self.get_or_create_glob(pkg, sym);
                            self.heap.retain_id(gid);
                            Some(Value::from_heap(gid))
                        } else {
                            None
                        }
                    }
                }
            } else if fh.is_defined(&self.heap) {
                let s = fh.to_perl_string(&self.heap, &self.interner).into_owned();
                if !s.is_empty() {
                    let (pkg, sym) = if let Some(pos) = s.rfind("::") {
                        let p = &s[..pos];
                        let n = &s[pos + 2..];
                        (
                            if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) },
                            self.interner.intern(n),
                        )
                    } else if matches!(s.as_str(), "STDIN" | "STDOUT" | "STDERR" | "ARGV" | "ARGVOUT") {
                        (SymId::MAIN, self.interner.intern(&s))
                    } else {
                        (self.current_package(), self.interner.intern(&s))
                    };
                    let gid = self.get_or_create_glob(pkg, sym);
                    self.heap.retain_id(gid);
                    Some(Value::from_heap(gid))
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(id) = self.resolve_io_id(fh) {
                self.selected_fh = Some(id);
            } else if let Some(nr) = new_ret {
                if let Some(id) = self.resolve_io_id(nr) {
                    self.selected_fh = Some(id);
                } else if let Some(gid) = nr.as_heap() {
                    if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
                        if g.package == SymId::MAIN && g.name == SymId::STDOUT {
                            self.selected_fh = self.get_std_io(SymId::STDOUT);
                        } else if g.package == SymId::MAIN && g.name == SymId::STDERR {
                            self.selected_fh = self.get_std_io(SymId::STDERR);
                        } else if g.package == SymId::MAIN && g.name == SymId::STDIN {
                            self.selected_fh = self.get_std_io(SymId::STDIN);
                        }
                    }
                }
            }
            if let Some(old_r) = self.selected_fh_ret.take() {
                self.heap.release(old_r);
            }
            self.selected_fh_ret = new_ret;
        }
        out
    }

    pub fn get_std_io(&self, name: SymId) -> Option<GcId> {
        let &gid = self.stashes.get(&(SymId::MAIN, name))?;
        match self.heap.get(gid)? {
            HeapObj::Glob(g) => g.io,
            _ => None,
        }
    }

    pub fn declare_perl_sub_stub(&mut self, pkg: SymId, name: SymId) {
        if let Some(&gid) = self.stashes.get(&(pkg, name)) {
            if matches!(self.heap.get(gid), Some(HeapObj::Glob(g)) if g.code.is_some()) {
                return;
            }
        }
        let cid = self.heap.alloc(HeapObj::Closure {
            func_id: u32::MAX,
            upvalues: Vec::new(),
            package: pkg,
        });
        let val = Value::from_heap(cid);
        self.set_sub_val(pkg, name, val);
        self.heap.release_id(cid);
    }

    #[inline]
    pub fn stash_hash_pkg(&self, id: GcId) -> Option<SymId> {
        self.stash_hashes
            .get(&id)
            .and_then(|&(pkg, gen)| if self.heap.is_alive_gen(id, gen) { Some(pkg) } else { None })
    }

    pub fn stash_equiv_names(&self, name: &str) -> Vec<String> {
        let norm = normalize_pkg_name(name);
        let mut out = vec![norm.to_owned()];
        if self.stash_alias_groups.is_empty() {
            return out;
        }
        let mut changed = true;
        while changed {
            changed = false;
            let snapshot = out.clone();
            for cur in snapshot {
                for grp in &self.stash_alias_groups {
                    for alias in grp {
                        if cur == *alias {
                            for other in grp {
                                if !out.contains(other) {
                                    out.push(other.clone());
                                    changed = true;
                                }
                            }
                        } else if let Some(rest) = cur.strip_prefix(&format!("{}::", alias)) {
                            for other in grp {
                                let mapped = format!("{}::{}", other, rest);
                                if !out.contains(&mapped) {
                                    out.push(mapped);
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        out
    }

    pub fn is_secondary_stash_alias(&self, name: &str) -> bool {
        let norm = name.trim_end_matches("::");
        for grp in &self.stash_alias_groups {
            for alias in grp.iter().skip(1) {
                if norm == alias || norm.starts_with(&format!("{}::", alias)) {
                    return true;
                }
            }
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn detach_stash_alias(&mut self, pkg_name: &str) {
        let norm = pkg_name.trim_end_matches("::");
        for grp in &mut self.stash_alias_groups {
            grp.retain(|p| p != norm);
        }
        self.stash_alias_groups.retain(|g| g.len() >= 2);
    }

    fn link_stash_alias(&mut self, dst: &str, src: &str) {
        let d = dst.trim_end_matches("::");
        let s = src.trim_end_matches("::");
        if d == s || d.is_empty() || s.is_empty() {
            return;
        }
        self.detach_stash_alias(d);
        if let Some(grp) = self.stash_alias_groups.iter_mut().find(|g| g.iter().any(|x| x == s)) {
            if !grp.iter().any(|x| x == d) {
                grp.push(d.to_owned());
            }
        } else {
            self.stash_alias_groups.push(vec![s.to_owned(), d.to_owned()]);
        }
    }

    #[cold]
    #[inline(never)]
    fn alias_stash_pkg(&mut self, dst_pkg_full: &str, src_pkg_full: &str) {
        let dst_norm = dst_pkg_full.trim_end_matches("::");
        let src_norm = src_pkg_full.trim_end_matches("::");
        let dst_pkg_sym = self.interner.intern(dst_norm);
        let src_pkg_sym = self.interner.intern(src_norm);
        if dst_pkg_sym == src_pkg_sym {
            return;
        }
        let dst_prefix = format!("{}::", dst_norm);
        let src_prefix = format!("{}::", src_norm);
        let to_rm: Vec<(SymId, SymId)> = self
            .stashes
            .keys()
            .copied()
            .filter(|&(p, k)| {
                (p == dst_pkg_sym && k != SymId::EMPTY)
                    || self.interner.resolve(p).starts_with(&dst_prefix)
            })
            .collect();
        if !to_rm.is_empty() {
            for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
            for e in &mut self.scalar_ic4 { e.0 = SymId::EMPTY; }
        }
        for (p, k) in to_rm {
            if let Some(og) = self.stashes.remove(&(p, k)) {
                let has_cv = matches!(self.heap.get(og), Some(HeapObj::Glob(g)) if g.code.is_some());
                if has_cv {
                    if let Some(prev) = self.detached_globs.insert((p, k), og) {
                        self.heap.release_id(prev);
                    }
                } else {
                    self.heap.release_id(og);
                }
            }
        }
        let to_copy: Vec<(Option<String>, SymId, GcId)> = self
            .stashes
            .iter()
            .filter_map(|(&(p, k), &g)| {
                if p == src_pkg_sym && k != SymId::EMPTY {
                    Some((None, k, g))
                } else {
                    let ps = self.interner.resolve(p);
                    ps.strip_prefix(&src_prefix).map(|rest| {
                        (Some(format!("{}::{}", dst_norm, rest)), k, g)
                    })
                }
            })
            .collect();
        for (mapped_opt, k, g) in to_copy {
            let dp = match mapped_opt {
                Some(ref ms) => self.interner.intern(ms),
                None => dst_pkg_sym,
            };
            self.heap.retain_id(g);
            if let Some(prev) = self.stashes.insert((dp, k), g) {
                self.heap.release_id(prev);
            }
        }
        self.link_stash_alias(dst_norm, src_norm);
        self.bump_pkg_gen(dst_pkg_sym);
        self.isa_epoch += 1;
    }

    pub fn set_perl_sub(&mut self, pkg: SymId, name: SymId, func_id: u32) {
        self.set_perl_sub_at(pkg, name, func_id, 0);
    }

    #[cold]
    #[inline(never)]
    fn warn_perl_redefine_if_needed(&mut self, pkg: SymId, name: SymId, func_id: u32, line: u32) {
        let old_code = self
            .stashes
            .get(&(pkg, name))
            .and_then(|&gid| match self.heap.get(gid) {
                Some(HeapObj::Glob(g)) => g.code,
                _ => None,
            });
        let Some(old_val) = old_code else {
            return;
        };
        let old_fid_opt = old_val.as_heap().and_then(|cid| match self.heap.get(cid) {
            Some(HeapObj::Closure { func_id: ofid, .. }) if (*ofid & 0x8000_0000) == 0 && *ofid != u32::MAX => {
                Some(*ofid as usize)
            }
            _ => None,
        });
        let was_const = self.const_subs.contains(&(pkg, name))
            || old_fid_opt.and_then(|of| self.subs.get(of)).is_some_and(|s| s.is_const_sub);
        let old_proto = old_fid_opt.and_then(|of| self.subs.get(of)).and_then(|s| s.proto.clone());
        let new_proto = self.subs.get(func_id as usize).and_then(|s| s.proto.clone());
        let sub_file = self
            .subs
            .get(func_id as usize)
            .map(|s| self.interner.resolve(s.file).to_owned())
            .unwrap_or_else(|| self.current_file());
        let eff_line = if line != 0 { line } else { self.current_line() };
        let pkg_s = self.interner.resolve(pkg).to_owned();
        let name_s = self.interner.resolve(name).to_owned();
        let frame_redef = self
            .frames
            .last()
            .is_some_and(|f| (f.warnings_mask & warn_flags::REDEFINE) != 0);
        let frame_redef_off = self
            .frames
            .last()
            .is_some_and(|f| (f.warnings_mask & warn_flags::REDEFINE_OFF) != 0);
        let sub_redef = self
            .subs
            .get(func_id as usize)
            .is_some_and(|s| s.uses_warnings && (s.warnings_mask & warn_flags::REDEFINE) != 0);
        let sub_redef_off = self
            .subs
            .get(func_id as usize)
            .is_some_and(|s| (s.warnings_mask & warn_flags::REDEFINE_OFF) != 0);
        let frame_proto_off = self
            .frames
            .last()
            .is_some_and(|f| (f.warnings_mask & warn_flags::PROTOTYPE_OFF) != 0);
        let sub_proto_off = self
            .subs
            .get(func_id as usize)
            .is_some_and(|s| (s.warnings_mask & warn_flags::PROTOTYPE_OFF) != 0);
        let redef_off = frame_redef_off || sub_redef_off;
        let proto_off = frame_proto_off || sub_proto_off;
        let warn_flag = self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        if old_proto != new_proto && !proto_off {
            let old_fmt = match old_proto {
                Some(ref p) => format!(" ({})", p),
                None => ": none".to_owned(),
            };
            let new_fmt = match new_proto {
                Some(ref p) => format!("({})", p),
                None => "none".to_owned(),
            };
            let msg = format!(
                "Prototype mismatch: sub {}::{}{} vs {} at {} line {}.\n",
                pkg_s, name_s, old_fmt, new_fmt, sub_file, eff_line
            );
            let _ = self.emit_runtime_warning(msg);
        }
        if !redef_off {
            if was_const {
                let msg = format!("Constant subroutine {} redefined at {} line {}.\n", name_s, sub_file, eff_line);
                let _ = self.emit_runtime_warning(msg);
            } else if old_fid_opt.is_some() && (warn_flag || frame_redef || sub_redef) {
                let msg = format!("Subroutine {} redefined at {} line {}.\n", name_s, sub_file, eff_line);
                let _ = self.emit_runtime_warning(msg);
            }
        }
    }

    pub fn set_perl_sub_at(&mut self, pkg: SymId, name: SymId, func_id: u32, line: u32) {
        if self.stashes.contains_key(&(pkg, name)) {
            self.warn_perl_redefine_if_needed(pkg, name, func_id, line);
        }
        if self.subs.get(func_id as usize).map(|s| s.is_const_sub).unwrap_or(false) {
            self.const_subs.insert((pkg, name));
        } else {
            self.const_subs.remove(&(pkg, name));
        }
        if let Some(proto) = self.subs.get(func_id as usize).and_then(|s| s.proto.as_ref()) {
            self.sub_proto_cache.insert((pkg, name), proto.clone());
        } else {
            self.sub_proto_cache.remove(&(pkg, name));
        }
        let cid = self.heap.alloc(HeapObj::Closure {
            func_id,
            upvalues: Vec::new(),
            package: pkg,
        });
        let val = Value::from_heap(cid);
        self.set_sub_val(pkg, name, val);
        self.heap.release_id(cid);
    }

    #[cold]
    #[inline(never)]
    fn warn_native_redefine_if_needed(&mut self, pkg: SymId, name: SymId) {
        let had_sub = self
            .stashes
            .get(&(pkg, name))
            .and_then(|&gid| match self.heap.get(gid) {
                Some(HeapObj::Glob(g)) => g.code,
                _ => None,
            })
            .is_some();
        if had_sub {
            let fidx = self.frames.len() - 1;
            let warn_on = (self.frame_at(fidx).warnings_mask & warn_flags::REDEFINE) != 0
                || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
            if warn_on {
                let msg = format!(
                    "Subroutine {}::{} redefined at {} line {}.\n",
                    self.interner.resolve(pkg),
                    self.interner.resolve(name),
                    self.current_file(),
                    self.current_line()
                );
                let _ = self.emit_runtime_warning(msg);
            }
        }
    }

    pub fn register_native_sub(&mut self, pkg: SymId, name: SymId, f: NativeFn) {
        if !self.frames.is_empty() {
            self.warn_native_redefine_if_needed(pkg, name);
        }
        if crate::stdlib::native_wants_lvalue(f) {
            self.has_arg_lvalue_writer = true;
        }
        let idx = self.native_entries.len();
        self.native_entries.push(SubEntry::Native(f));
        // Encode native entry using synthetic func_id >= 0x8000_0000
        let cid = self.heap.alloc(HeapObj::Closure {
            func_id: 0x8000_0000 | (idx as u32),
            upvalues: Vec::new(),
            package: pkg,
        });
        let val = Value::from_heap(cid);
        self.set_sub_val(pkg, name, val);
        self.heap.release_id(cid);
    }

    pub fn register_constant_sub(&mut self, pkg: SymId, name: SymId, v: Value) {
        self.const_subs.insert((pkg, name));
        self.heap.retain(v);
        let idx = self.native_entries.len();
        self.native_entries.push(SubEntry::Constant(v));
        let cid = self.heap.alloc(HeapObj::Closure {
            func_id: 0x8000_0000 | (idx as u32),
            upvalues: Vec::new(),
            package: pkg,
        });
        let val = Value::from_heap(cid);
        self.set_sub_val(pkg, name, val);
        self.heap.release_id(cid);
    }

    pub fn register_constant_list_sub(&mut self, pkg: SymId, name: SymId, vals: Vec<Value>) {
        for &v in &vals {
            self.heap.retain(v);
        }
        let idx = self.native_entries.len();
        self.native_entries.push(SubEntry::ConstantList(vals));
        let cid = self.heap.alloc(HeapObj::Closure {
            func_id: 0x8000_0000 | (idx as u32),
            upvalues: Vec::new(),
            package: pkg,
        });
        let val = Value::from_heap(cid);
        self.set_sub_val(pkg, name, val);
        self.heap.release_id(cid);
    }

    pub fn set_overload(&mut self, pkg: SymId, op: String, handler: Value) {
        self.heap.retain(handler);
        if let Some(old) = self.overloads.insert((pkg, op), handler) {
            self.heap.release(old);
        }
    }

    pub fn set_tied_scalar(&mut self, cell_id: GcId, obj: Value) {
        self.heap.retain(obj);
        if let Some(old) = self.tied_scalars.insert_live(cell_id, obj, &self.heap) {
            self.heap.release(old);
        }
    }

    pub fn remove_tied_scalar(&mut self, cell_id: GcId) {
        if let Some(old) = self.tied_scalars.remove_live(cell_id) {
            self.heap.release(old);
        }
    }

    pub fn get_tied_scalar(&self, cell_id: GcId) -> Option<Value> {
        self.tied_scalars.get_live(cell_id, &self.heap)
    }

    fn find_overload(&mut self, v: Value, op: &str) -> Option<Value> {
        if self.overloads.is_empty() {
            return None;
        }
        let tid = v.as_blessable_or_target(&self.heap)?;
        let pkg = self.heap.blessed(tid)?;
        let mro = self.linear_isa(pkg);
        for cls in mro {
            if let Some(&h) = self.overloads.get(&(cls, op.to_owned())) {
                return Some(h);
            }
        }
        None
    }

    pub fn is_overloaded(&mut self, v: Value) -> bool {
        if self.overloads.is_empty() {
            return false;
        }
        let Some(tid) = v.as_blessable_or_target(&self.heap) else {
            return false;
        };
        let Some(pkg) = self.heap.blessed(tid) else {
            return false;
        };
        let mro = self.linear_isa(pkg);
        mro.iter().any(|&cls| self.overloads.keys().any(|(p, _)| *p == cls))
    }

    fn overload_fallback(&mut self, v: Value) -> Option<bool> {
        let fb = self.find_overload(v, "fallback")?;
        if !fb.is_defined(&self.heap) {
            None
        } else {
            Some(fb.is_truthy(&self.heap))
        }
    }

    fn call_overload_handler(&mut self, obj: Value, handler: Value, args: Vec<Value>) -> VmResult<Value> {
        let saved_list = std::mem::take(&mut self.list_buf);
        let saved_lw = self.list_written;
        self.list_written = false;
        let out = self.call_overload_handler_inner(obj, handler, args);
        for v in self.list_buf.drain(..) {
            self.heap.release(v);
        }
        self.list_buf = saved_list;
        self.list_written = saved_lw;
        out
    }

    fn call_overload_handler_inner(&mut self, obj: Value, handler: Value, args: Vec<Value>) -> VmResult<Value> {
        let is_clos = handler
            .as_heap()
            .and_then(|id| self.heap.get(id))
            .map(|o| matches!(o, HeapObj::Closure { .. }))
            .unwrap_or(false);
        if is_clos {
            return self.call_value(handler, args, Context::Scalar);
        }
        let mname = handler.to_perl_string(&self.heap, &self.interner).into_owned();
        let msym = self.interner.intern(&mname);
        let tid = obj.as_blessable_or_target(&self.heap);
        let pkg = tid.and_then(|id| self.heap.blessed(id)).unwrap_or(SymId::MAIN);
        if let Some((entry, _, _)) = self.lookup_method(pkg, msym, false) {
            match entry {
                SubEntry::Perl { func_id, upvalues } => {
                    for &u in &upvalues {
                        self.heap.retain_id(u);
                    }
                    return self.exec_func(func_id, args, upvalues, Context::Scalar);
                }
                SubEntry::Native(f) => {
                    let r = self.invoke_native_sub(f, &args, Context::Scalar);
                    for a in args {
                        self.heap.release(a);
                    }
                    return r;
                }
                SubEntry::Constant(v) => {
                    for a in args {
                        self.heap.release(a);
                    }
                    self.heap.retain(v);
                    return Ok(v);
                }
                SubEntry::ConstantList(vals) => {
                    for a in args {
                        self.heap.release(a);
                    }
                    let last = vals.last().copied().unwrap_or(Value::UNDEF);
                    self.heap.retain(last);
                    return Ok(last);
                }
            }
        }
        for a in args {
            self.heap.release(a);
        }
        Err(format!("Can't locate overload method \"{}\"", mname))
    }

    pub fn call_unary_overload(&mut self, v: Value, op: &str) -> Option<VmResult<Value>> {
        if self.overloads.is_empty() || !self.is_overloaded(v) {
            return None;
        }
        if let Some(h) = self.find_overload(v, op) {
            self.heap.retain(v);
            return Some(self.call_overload_handler(v, h, vec![v, Value::UNDEF, Value::UNDEF]));
        }
        match op {
            "bool" => {
                if let Some(h) = self.find_overload(v, "0+") {
                    self.heap.retain(v);
                    return Some(self.call_overload_handler(v, h, vec![v, Value::UNDEF, Value::UNDEF]));
                }
                if let Some(h) = self.find_overload(v, "\"\"") {
                    self.heap.retain(v);
                    return Some(self.call_overload_handler(v, h, vec![v, Value::UNDEF, Value::UNDEF]));
                }
            }
            "0+" => {
                if let Some(h) = self.find_overload(v, "\"\"") {
                    self.heap.retain(v);
                    return Some(self.call_overload_handler(v, h, vec![v, Value::UNDEF, Value::UNDEF]));
                }
                if let Some(h) = self.find_overload(v, "bool") {
                    self.heap.retain(v);
                    return Some(self.call_overload_handler(v, h, vec![v, Value::UNDEF, Value::UNDEF]));
                }
            }
            "\"\"" => {
                if let Some(h) = self.find_overload(v, "0+") {
                    self.heap.retain(v);
                    return Some(self.call_overload_handler(v, h, vec![v, Value::UNDEF, Value::UNDEF]));
                }
                if let Some(h) = self.find_overload(v, "bool") {
                    self.heap.retain(v);
                    return Some(self.call_overload_handler(v, h, vec![v, Value::UNDEF, Value::UNDEF]));
                }
            }
            _ => {}
        }
        None
    }

    pub fn overload_to_perl_string(&mut self, v: Value) -> VmResult<String> {
        if let Some(res) = self.call_unary_overload(v, "\"\"") {
            let rv = res?;
            let s = rv.to_perl_string(&self.heap, &self.interner).into_owned();
            self.heap.release(rv);
            return Ok(s);
        }
        Ok(v.to_perl_string(&self.heap, &self.interner).into_owned())
    }

    pub fn overload_to_f64(&mut self, v: Value) -> VmResult<f64> {
        if let Some(res) = self.call_unary_overload(v, "0+") {
            let rv = res?;
            let f = rv.to_f64(&self.heap);
            self.heap.release(rv);
            return Ok(f);
        }
        Ok(v.to_f64(&self.heap))
    }

    fn overload_is_truthy(&mut self, v: Value) -> VmResult<bool> {
        if let Some(res) = self.call_unary_overload(v, "bool") {
            let rv = res?;
            let b = rv.is_truthy(&self.heap);
            self.heap.release(rv);
            return Ok(b);
        }
        Ok(v.is_truthy(&self.heap))
    }

    #[cold]
    #[inline(never)]
    fn call_binop_overload(&mut self, va: Value, vb: Value, op: &str) -> Option<VmResult<Value>> {
        if self.overloads.is_empty() {
            return None;
        }
        let oa = self.is_overloaded(va);
        let ob = self.is_overloaded(vb);
        if !oa && !ob {
            return None;
        }
        if oa {
            if let Some(h) = self.find_overload(va, op) {
                self.heap.retain(va);
                self.heap.retain(vb);
                return Some(self.call_overload_handler(va, h, vec![va, vb, Value::FALSE]));
            }
        }
        if ob {
            if let Some(h) = self.find_overload(vb, op) {
                self.heap.retain(vb);
                self.heap.retain(va);
                return Some(self.call_overload_handler(vb, h, vec![vb, va, Value::ONE]));
            }
        }
        // Autogenerated relational ops from ==, <=>, cmp
        match op {
            "!=" => {
                if oa && self.find_overload(va, "==").is_some()
                    || ob && self.find_overload(vb, "==").is_some()
                {
                    if let Some(res) = self.call_binop_overload(va, vb, "==") {
                        return Some(res.map(|v| {
                            let b = !v.is_truthy(&self.heap);
                            self.heap.release(v);
                            if b { Value::ONE } else { Value::FALSE }
                        }));
                    }
                }
                if oa && self.find_overload(va, "<=>").is_some()
                    || ob && self.find_overload(vb, "<=>").is_some()
                {
                    if let Some(res) = self.call_binop_overload(va, vb, "<=>") {
                        return Some(res.map(|v| {
                            let c = v.to_f64(&self.heap);
                            self.heap.release(v);
                            if c != 0.0 && !c.is_nan() { Value::ONE } else { Value::FALSE }
                        }));
                    }
                }
            }
            "==" | "<" | "<=" | ">" | ">=" => {
                if oa && self.find_overload(va, "<=>").is_some()
                    || ob && self.find_overload(vb, "<=>").is_some()
                {
                    if let Some(res) = self.call_binop_overload(va, vb, "<=>") {
                        return Some(res.map(|v| {
                            let c = v.to_f64(&self.heap);
                            self.heap.release(v);
                            let hit = match op {
                                "==" => c == 0.0,
                                "<" => c < 0.0,
                                "<=" => c <= 0.0,
                                ">" => c > 0.0,
                                ">=" => c >= 0.0,
                                _ => false,
                            };
                            if hit { Value::ONE } else { Value::FALSE }
                        }));
                    }
                }
            }
            "eq" | "ne" | "lt" | "le" | "gt" | "ge" => {
                if oa && self.find_overload(va, "cmp").is_some()
                    || ob && self.find_overload(vb, "cmp").is_some()
                {
                    if let Some(res) = self.call_binop_overload(va, vb, "cmp") {
                        return Some(res.map(|v| {
                            let c = v.to_i64(&self.heap);
                            self.heap.release(v);
                            let hit = match op {
                                "eq" => c == 0,
                                "ne" => c != 0,
                                "lt" => c < 0,
                                "le" => c <= 0,
                                "gt" => c > 0,
                                "ge" => c >= 0,
                                _ => false,
                            };
                            if hit { Value::ONE } else { Value::FALSE }
                        }));
                    }
                }
            }
            "." => {
                let can_autogen_a = oa
                    && self.overload_fallback(va) != Some(false)
                    && self.find_overload(va, "\"\"").is_some();
                let can_autogen_b = ob
                    && self.overload_fallback(vb) != Some(false)
                    && self.find_overload(vb, "\"\"").is_some();
                if can_autogen_a || can_autogen_b {
                    return None;
                }
            }
            _ => {}
        }
        // Check `nomethod`
        if oa {
            if let Some(h) = self.find_overload(va, "nomethod") {
                self.heap.retain(va);
                self.heap.retain(vb);
                let ops_v = self.heap.alloc_str(op.to_owned());
                return Some(self.call_overload_handler(va, h, vec![va, vb, Value::FALSE, ops_v]));
            }
        }
        if ob {
            if let Some(h) = self.find_overload(vb, "nomethod") {
                self.heap.retain(vb);
                self.heap.retain(va);
                let ops_v = self.heap.alloc_str(op.to_owned());
                return Some(self.call_overload_handler(vb, h, vec![vb, va, Value::ONE, ops_v]));
            }
        }
        // Fallback using `0+` or `""`
        let fb = if oa { self.overload_fallback(va) } else { self.overload_fallback(vb) };
        if fb == Some(false) {
            return Some(Err(format!("Operation \"{}\": no method found", op)));
        }
        None
    }

    fn try_concat_overload(&mut self, va: Value, vb: Value) -> Option<VmResult<Value>> {
        if self.overloads.is_empty() {
            return None;
        }
        if let Some(res) = self.call_binop_overload(va, vb, ".") {
            return Some(res);
        }
        if self.is_overloaded(va) || self.is_overloaded(vb) {
            let res: VmResult<Value> = (|| {
                let sa = self.overload_to_perl_string(va)?;
                let sb = self.overload_to_perl_string(vb)?;
                let mut out = String::with_capacity(sa.len() + sb.len());
                out.push_str(&sa);
                out.push_str(&sb);
                Ok(self.heap.alloc_str(out))
            })();
            return Some(res);
        }
        None
    }

    fn resolve_overload_container(&mut self, tv: Value, is_hash: bool) -> VmResult<Option<Value>> {
        if self.overloads.is_empty() {
            return Ok(None);
        }
        let op = if is_hash { "%{}" } else { "@{}" };
        if let Some(h) = self.find_overload(tv, op) {
            self.heap.retain(tv);
            let res = self.call_overload_handler(tv, h, vec![tv, Value::UNDEF, Value::UNDEF])?;
            return Ok(Some(res));
        }
        Ok(None)
    }

    fn call_tied_container_method(
        &mut self,
        tie_obj: Value,
        method: SymId,
        extra: &[Value],
        ctx: Context,
    ) -> Option<VmResult<Value>> {
        let tid = tie_obj.as_blessable_or_target(&self.heap)?;
        let pkg = self.heap.blessed(tid)?;
        let mro = self.linear_isa(pkg);
        let mval = mro
            .iter()
            .find_map(|&c| self.find_sub_in_pkg(c, method))
            .or_else(|| self.find_sub_in_pkg(SymId::UNIVERSAL, method))?;
        let mut call_args = Vec::with_capacity(1 + extra.len());
        self.heap.retain(tie_obj);
        call_args.push(tie_obj);
        for &a in extra {
            self.heap.retain(a);
            call_args.push(a);
        }
        if ctx == Context::List {
            Some(self.call_value(mval, call_args, ctx))
        } else {
            let saved_list = std::mem::take(&mut self.list_buf);
            let saved_lw = self.list_written;
            self.list_written = false;
            let res = self.call_value(mval, call_args, ctx);
            for v in self.list_buf.drain(..) {
                self.heap.release(v);
            }
            self.list_buf = saved_list;
            self.list_written = saved_lw;
            Some(res)
        }
    }

    #[cold]
    #[inline(never)]
    pub fn read_cell_maybe_tied(&mut self, cid: GcId) -> VmResult<Value> {
        if let Some(HeapObj::LvalueSubstr { target, offset, len, is_vec }) = self.heap.get(cid) {
            let (t, o, l, iv) = (*target, *offset, *len, *is_vec);
            return self.read_lvalue_substr(t, o, l, iv);
        }
        if matches!(self.heap.get(cid), Some(HeapObj::LvalueElem { .. })) {
            let v = self.deref_lvalue_elem(Value::from_heap(cid));
            self.heap.retain(v);
            return Ok(v);
        }
        if matches!(self.heap.get(cid), Some(HeapObj::Glob(_))) {
            self.heap.retain_id(cid);
            return Ok(Value::from_heap(cid));
        }
        if let Some(tie_obj) = self.tied_scalars.get_live(cid, &self.heap) {
            let fetch_sym = self.interner.intern("FETCH");
            let pkg = tie_obj.as_blessable_or_target(&self.heap).and_then(|id| self.heap.blessed(id));
            if let Some(p) = pkg {
                let mro = self.linear_isa(p);
                if let Some(mval) = mro.iter().find_map(|&c| self.find_sub_in_pkg(c, fetch_sym)) {
                    let saved_list = std::mem::take(&mut self.list_buf);
                    let saved_lw = self.list_written;
                    self.heap.retain(tie_obj);
                    let res = self.call_value(mval, vec![tie_obj], Context::Scalar);
                    for v in self.list_buf.drain(..) {
                        self.heap.release(v);
                    }
                    self.list_buf = saved_list;
                    self.list_written = saved_lw;
                    return res;
                }
            }
            return Ok(Value::UNDEF);
        }
        let v = self.heap.cell_get(cid);
        self.heap.retain(v);
        Ok(v)
    }

    #[inline]
    pub fn cur_unicode_strings(&self) -> bool {
        self.frames
            .last()
            .map(|f| (f.warnings_mask & warn_flags::UNICODE_STRINGS) != 0)
            .unwrap_or(false)
    }

    #[inline]
    pub fn cur_use_locale(&self) -> bool {
        self.frames
            .last()
            .map(|f| (f.warnings_mask & warn_flags::LOCALE) != 0)
            .unwrap_or(false)
    }

    #[inline]
    pub fn is_named_capture_hash(&self, id: GcId) -> bool {
        id == self.plus_hash_id || id == self.minus_hash_id
    }

    #[inline]
    pub fn is_readonly(&self, id: GcId) -> bool {
        Some(id) == self.sv_undef_cell
            || Some(id) == self.sv_yes_cell
            || Some(id) == self.sv_no_cell
            || (!self.readonly_ids.is_empty()
                && self.readonly_ids.get(&id).copied() == Some(self.heap.gen_of(id)))
    }

    #[inline]
    pub fn set_readonly(&mut self, id: GcId, ro: bool) {
        if ro {
            let g = self.heap.gen_of(id);
            self.readonly_ids.insert(id, g);
        } else {
            self.readonly_ids.remove(&id);
        }
    }

    #[cold]
    #[inline(never)]
    pub fn write_cell_maybe_tied(&mut self, cid: GcId, val: Value) -> VmResult<()> {
        if matches!(self.heap.get(cid), Some(HeapObj::LvalueSubstr { .. } | HeapObj::LvalueElem { .. })) {
            return self.write_lvalue_target(Value::from_heap(cid), val);
        }
        if matches!(self.heap.get(cid), Some(HeapObj::Glob(_))) {
            return Ok(());
        }
        if self.is_readonly(cid) {
            return Err(self.err_at("Modification of a read-only value attempted"));
        }
        if let Some(tie_obj) = self.tied_scalars.get_live(cid, &self.heap) {
            let store_sym = self.interner.intern("STORE");
            let pkg = tie_obj.as_blessable_or_target(&self.heap).and_then(|id| self.heap.blessed(id));
            if let Some(p) = pkg {
                let mro = self.linear_isa(p);
                if let Some(mval) = mro.iter().find_map(|&c| self.find_sub_in_pkg(c, store_sym)) {
                    let saved_list = std::mem::take(&mut self.list_buf);
                    let saved_lw = self.list_written;
                    self.heap.retain(tie_obj);
                    self.heap.retain(val);
                    let res = self.call_value(mval, vec![tie_obj, val], Context::Void);
                    for v in self.list_buf.drain(..) {
                        self.heap.release(v);
                    }
                    self.list_buf = saved_list;
                    self.list_written = saved_lw;
                    let r = res?;
                    self.heap.release(r);
                    return Ok(());
                }
            }
            return Ok(());
        }
        self.heap.cell_set(cid, val);
        if !self.heap.pending_destroys.is_empty() {
            self.drain_destroys();
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    pub fn bump_if_isa_array(&mut self, arr_id: GcId) {
        if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&arr_id) {
            self.isa_epoch += 1;
        }
    }

    #[inline]
    fn val_to_i64_wrapping(&self, v: Value) -> i64 {
        if let Some(i) = v.as_inline_int() {
            return i;
        }
        if let Some(bi) = self.as_exact_bigint_i128(v) {
            return bi as i64;
        }
        v.to_u64(&self.heap) as i64
    }

    #[inline]
    fn as_exact_bigint_i128(&self, v: Value) -> Option<i128> {
        if let Some(i) = v.as_inline_int() {
            return Some(i as i128);
        }
        if let Some(id) = v.as_heap() {
            if let Some(HeapObj::BigInt(bi)) = self.heap.get(id) {
                return Some(*bi);
            }
            if let Some(HeapObj::ScalarCell(inner)) = self.heap.get(id) {
                return self.as_exact_bigint_i128(*inner);
            }
        }
        None
    }

    pub fn get_sv_const_cell(&mut self, kind: u8) -> GcId {
        match kind {
            1 => {
                if let Some(id) = self.sv_yes_cell {
                    return id;
                }
                let id = self.heap.alloc(HeapObj::ScalarCell(Value::ONE));
                self.heap.retain_id(id);
                self.sv_yes_cell = Some(id);
                id
            }
            2 => {
                if let Some(id) = self.sv_no_cell {
                    return id;
                }
                let id = self.heap.alloc(HeapObj::ScalarCell(Value::FALSE));
                self.heap.retain_id(id);
                self.sv_no_cell = Some(id);
                id
            }
            _ => {
                if let Some(id) = self.sv_undef_cell {
                    return id;
                }
                let id = self.heap.alloc(HeapObj::ScalarCell(Value::UNDEF));
                self.heap.retain_id(id);
                self.sv_undef_cell = Some(id);
                id
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub fn read_lvalue_substr(&mut self, target: GcId, offset: i64, len: Option<i64>, is_vec: bool) -> VmResult<Value> {
        let base_val = match self.heap.get(target) {
            Some(HeapObj::ScalarCell(_)) => self.read_cell_maybe_tied(target)?,
            Some(HeapObj::LvalueElem { .. }) => {
                let v = self.deref_lvalue_elem(Value::from_heap(target));
                self.heap.retain(v);
                v
            }
            _ => {
                let v = Value::from_heap(target);
                self.heap.retain(v);
                v
            }
        };
        let s = if !self.overloads.is_empty() && self.is_overloaded(base_val) {
            self.overload_to_perl_string(base_val)?
        } else {
            base_val.to_perl_string(&self.heap, &self.interner).into_owned()
        };
        self.heap.release(base_val);
        if is_vec {
            let bits_i = len.unwrap_or(8);
            let bits = match bits_i {
                1 | 2 | 4 | 8 | 16 | 32 | 64 => bits_i as usize,
                _ => return Err(format!("Illegal number of bits in vec: {}\n", bits_i)),
            };
            if offset < 0 {
                return Ok(Value::ZERO);
            }
            let res = crate::builtins::perl_vec_get(&s, offset as usize, bits);
            return Ok(Value::from_i128(res as i128, &mut self.heap));
        }
        let chars: Vec<char> = s.chars().collect();
        let total = chars.len() as i64;
        if offset > total || (offset < 0 && total + offset < 0) {
            return Ok(Value::UNDEF);
        }
        let start = if offset < 0 {
            (total + offset).max(0) as usize
        } else {
            (offset as usize).min(chars.len())
        };
        let end = match len {
            Some(l) if l < 0 => (total + l).max(start as i64) as usize,
            Some(l) => (start as i64 + l).min(total) as usize,
            None => chars.len(),
        }
        .max(start);
        let slice: String = chars[start..end].iter().collect();
        Ok(self.heap.alloc_str(slice))
    }

    #[cold]
    #[inline(never)]
    pub fn write_lvalue_target(&mut self, target_val: Value, new_val: Value) -> VmResult<()> {
        let Some(tid) = target_val.as_heap() else {
            return Ok(());
        };
        enum TargetKind {
            ScalarCell,
            LvalueElem { container: GcId, key: Value, is_hash: bool },
            LvalueSubstr { target: GcId, offset: i64, len: Option<i64>, is_vec: bool },
            Other,
        }
        let kind = match self.heap.get(tid) {
            Some(HeapObj::ScalarCell(_)) => TargetKind::ScalarCell,
            Some(HeapObj::LvalueElem { container, key, is_hash }) => TargetKind::LvalueElem {
                container: *container,
                key: *key,
                is_hash: *is_hash,
            },
            Some(HeapObj::LvalueSubstr { target, offset, len, is_vec }) => TargetKind::LvalueSubstr {
                target: *target,
                offset: *offset,
                len: *len,
                is_vec: *is_vec,
            },
            _ => TargetKind::Other,
        };
        match kind {
            TargetKind::ScalarCell => {
                self.invalidate_pos_cell(tid);
                self.write_cell_maybe_tied(tid, new_val)?;
            }
            TargetKind::LvalueElem { container, key, is_hash } => {
                if !is_hash && key == Value::from_small_str("\x00POS").unwrap() {
                    let pkey = PosKey::Cell(container, self.heap.slot_gen(container));
                    if !new_val.is_defined(&self.heap) {
                        self.pos_map.remove(&pkey);
                    } else {
                        let cur = self.heap.cell_get(container);
                        let known_ascii = cur.as_heap().and_then(|sid| self.heap.str_is_ascii(sid));
                        let s = cur.to_perl_string(&self.heap, &self.interner);
                        let char_len = if known_ascii == Some(true) || s.is_ascii() {
                            s.len() as i64
                        } else {
                            s.chars().count() as i64
                        };
                        let mut p = new_val.to_i64(&self.heap);
                        if p < 0 { p += char_len; }
                        let clamped_chars = p.clamp(0, char_len) as usize;
                        let sig = self.val_pos_sig(cur);
                        let bp = self.pos_map.char_to_byte_cached(pkey, sig, &s, known_ascii, clamped_chars);
                        self.pos_map.insert(pkey, (bp, sig));
                    }
                } else if !is_hash && key == Value::from_small_str("\x00KEYS").unwrap() {
                    let n = new_val.to_i64(&self.heap).max(0) as usize;
                    if let Some(HeapObj::Hash(m)) = self.heap.get_mut(container) {
                        m.reserve_min_buckets(n);
                    }
                } else if !is_hash && key == Value::from_small_str("\x00#").unwrap() {
                    let new_len = (new_val.to_i64(&self.heap) + 1).max(0) as usize;
                    if let Some(tie_obj) = self.tied_arrays.get_live(container, &self.heap) {
                        let lv = Value::from_i64(new_len as i64, &mut self.heap);
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORESIZE, &[lv], Context::Void) {
                            let r = res?;
                            self.heap.release(r);
                        }
                        self.heap.release(lv);
                    } else {
                        let mut removed = Vec::new();
                        if let Some(HeapObj::Array(arr)) = self.heap.get_mut(container) {
                            if new_len > arr.len() {
                                arr.resize(new_len, Value::UNDEF);
                            } else if new_len < arr.len() {
                                removed = arr.split_off(new_len);
                            }
                        }
                        for rv in removed {
                            if rv.is_heap() { self.heap.release(rv); }
                        }
                    }
                } else if !is_hash && matches!(self.heap.get(container), Some(HeapObj::ScalarCell(_))) {
                    self.invalidate_pos_cell(container);
                    self.write_cell_maybe_tied(container, new_val)?;
                } else if is_hash {
                    if let Some(tie_obj) = self.tied_hashes.get_live(container, &self.heap) {
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[key, new_val], Context::Void) {
                            let r = res?;
                            self.heap.release(r);
                        }
                        return Ok(());
                    }
                    let ks = key.to_perl_string(&self.heap, &self.interner).into_owned();
                    if !self.readonly_hash_keys.is_empty()
                        && self.readonly_hash_keys.contains(&(container, self.heap.gen_of(container), ks.clone()))
                    {
                        return Err(self.err_at("Modification of a read-only value attempted"));
                    }
                    self.heap.retain(new_val);
                    if let Some(HeapObj::Hash(m)) = self.heap.get_mut(container) {
                        if let Some(old) = m.insert(ks, new_val) {
                            if old.is_heap() { self.heap.release(old); }
                        }
                    } else {
                        self.heap.release(new_val);
                    }
                } else {
                    let mut idx = key.to_i64(&self.heap);
                    if let Some(tie_obj) = self.tied_arrays.get_live(container, &self.heap) {
                        if idx < 0 {
                            if let Some(res) = self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                                let rv = res?;
                                idx += rv.to_i64(&self.heap);
                                self.heap.release(rv);
                            }
                        }
                        if idx >= 0 {
                            let iv = Value::from_i64(idx, &mut self.heap);
                            if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[iv, new_val], Context::Void) {
                                let r = res?;
                                self.heap.release(r);
                            }
                            self.heap.release(iv);
                        }
                        return Ok(());
                    }
                    if idx >= 0 {
                        let u = idx as usize;
                        self.heap.retain(new_val);
                        if let Some(HeapObj::Array(a)) = self.heap.get_mut(container) {
                            if u >= a.len() {
                                a.resize(u + 1, Value::UNDEF);
                            }
                            let old = a[u];
                            a[u] = new_val;
                            if old.is_heap() { self.heap.release(old); }
                        } else {
                            self.heap.release(new_val);
                        }
                    }
                }
            }
            TargetKind::LvalueSubstr { target, offset, len, is_vec } => {
                let base_val = match self.heap.get(target) {
                    Some(HeapObj::ScalarCell(_)) => self.read_cell_maybe_tied(target)?,
                    Some(HeapObj::LvalueElem { .. }) => {
                        let v = self.deref_lvalue_elem(Value::from_heap(target));
                        self.heap.retain(v);
                        v
                    }
                    _ => {
                        let v = Value::from_heap(target);
                        self.heap.retain(v);
                        v
                    }
                };
                let mut s = if !self.overloads.is_empty() && self.is_overloaded(base_val) {
                    self.overload_to_perl_string(base_val)?
                } else {
                    base_val.to_perl_string(&self.heap, &self.interner).into_owned()
                };
                self.heap.release(base_val);
                if is_vec {
                    let bits_i = len.unwrap_or(8);
                    let bits = match bits_i {
                        1 | 2 | 4 | 8 | 16 | 32 | 64 => bits_i as usize,
                        _ => return Err(format!("Illegal number of bits in vec: {}\n", bits_i)),
                    };
                    if offset < 0 {
                        return Err("Negative offset to vec in lvalue context\n".to_owned());
                    }
                    if offset >= (1i64 << 34) {
                        return Err("Out of memory!\n".to_owned());
                    }
                    let val = new_val
                        .as_exact_i128(&self.heap)
                        .map(|v| v as u64)
                        .unwrap_or_else(|| new_val.to_i64(&self.heap) as u64);
                    crate::builtins::perl_vec_set(&mut s, offset as usize, bits, val);
                    let nv = self.heap.alloc_str(s);
                    let res = self.write_lvalue_target(Value::from_heap(target), nv);
                    self.heap.release(nv);
                    res?;
                    return Ok(());
                }
                let repl = new_val.to_perl_string(&self.heap, &self.interner).into_owned();
                let chars: Vec<char> = s.chars().collect();
                let total = chars.len() as i64;
                if offset > total || (offset < 0 && total + offset < 0) {
                    return Err(self.err_at("substr outside of string"));
                }
                let start = if offset < 0 {
                    (total + offset).max(0) as usize
                } else {
                    (offset as usize).min(chars.len())
                };
                let end = match len {
                    Some(l) if l < 0 => (total + l).max(start as i64) as usize,
                    Some(l) => (start as i64 + l).min(total) as usize,
                    None => chars.len(),
                }
                .max(start);
                let byte_start = s.char_indices().nth(start).map(|(b, _)| b).unwrap_or(s.len());
                let byte_end = if end == start {
                    byte_start
                } else {
                    s.char_indices().nth(end).map(|(b, _)| b).unwrap_or(s.len())
                };
                s.replace_range(byte_start..byte_end, &repl);
                let nv = self.heap.alloc_str(s);
                let res = self.write_lvalue_target(Value::from_heap(target), nv);
                self.heap.release(nv);
                res?;
            }
            TargetKind::Other => {}
        }
        Ok(())
    }

    pub fn deref_lvalue_elem(&self, v: Value) -> Value {
        if let Some(id) = v.as_heap() {
            if let Some(HeapObj::LvalueElem { container, key, is_hash }) = self.heap.get(id) {
                let container = *container;
                let key = *key;
                let is_hash = *is_hash;
                if is_hash {
                    if key.is_small_str() {
                        return match self.heap.get(container) {
                            Some(HeapObj::Hash(m)) => m.get_by_val(key, "").unwrap_or(Value::UNDEF),
                            _ => Value::UNDEF,
                        };
                    }
                    let ks = key.to_perl_string(&self.heap, &self.interner);
                    return match self.heap.get(container) {
                        Some(HeapObj::Hash(m)) => m.get_str(&ks).unwrap_or(Value::UNDEF),
                        _ => Value::UNDEF,
                    };
                } else {
                    if key == Value::from_small_str("\x00POS").unwrap() {
                        let pkey = PosKey::Cell(container, self.heap.slot_gen(container));
                        let cur = self.heap.cell_get(container);
                        let sig = self.val_pos_sig(cur);
                        let entry = match self.pos_map.last {
                            Some((k, p, s)) if k == pkey => Some((p, s)),
                            _ => self.pos_map.map.get(&pkey).copied(),
                        };
                        return match entry {
                            Some((bp, s)) if s == sig => {
                                let text = cur.to_perl_string(&self.heap, &self.interner);
                                let cp = self.pos_map.byte_to_char_readonly(pkey, sig, &text, None, bp);
                                Value::from_i48_unchecked(cp as i64)
                            }
                            _ => Value::UNDEF,
                        };
                    }
                    if key == Value::from_small_str("\x00KEYS").unwrap() {
                        return match self.heap.get(container) {
                            Some(HeapObj::Hash(m)) => Value::from_i48_unchecked(m.len() as i64),
                            Some(HeapObj::Array(arr)) => Value::from_i48_unchecked(arr.len() as i64),
                            _ => Value::ZERO,
                        };
                    }
                    if key == Value::from_small_str("\x00#").unwrap() {
                        return match self.heap.get(container) {
                            Some(HeapObj::Array(arr)) => Value::from_i48_unchecked(arr.len() as i64 - 1),
                            _ => Value::from_i48_unchecked(-1),
                        };
                    }
                    if let Some(HeapObj::ScalarCell(inner)) = self.heap.get(container) {
                        return *inner;
                    }
                    let mut idx = key.to_i64(&self.heap);
                    return match self.heap.get(container) {
                        Some(HeapObj::Array(arr)) => {
                            if idx < 0 { idx += arr.len() as i64; }
                            if idx >= 0 { arr.get(idx as usize).copied().unwrap_or(Value::UNDEF) } else { Value::UNDEF }
                        }
                        _ => Value::UNDEF,
                    };
                }
            }
        }
        v
    }

    #[inline]
    pub fn deref_lvalue_owned(&mut self, v: Value) -> VmResult<Value> {
        if let Some(id) = v.as_heap() {
            if matches!(
                self.heap.get(id),
                Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
            ) {
                return self.deref_lvalue_owned_slow(v, id);
            }
            self.heap.retain_id(id);
        }
        Ok(v)
    }

    #[cold]
    #[inline(never)]
    fn deref_lvalue_elem_maybe_tied(&mut self, v: Value, id: GcId) -> VmResult<Value> {
        if let Some(HeapObj::LvalueElem { container, key, is_hash }) = self.heap.get(id) {
            let (container, key, is_hash) = (*container, *key, *is_hash);
            if is_hash {
                if let Some(tie_obj) = self.tied_hashes.get_live(container, &self.heap) {
                    return match self.call_tied_container_method(tie_obj, SymId::FETCH, &[key], Context::Scalar) {
                        Some(res) => res,
                        None => Ok(Value::UNDEF),
                    };
                }
            } else if key == Value::from_small_str("\x00#").unwrap() {
                if let Some(tie_obj) = self.tied_arrays.get_live(container, &self.heap) {
                    let sz = match self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                        Some(res) => {
                            let rv = res?;
                            let n = rv.to_i64(&self.heap);
                            self.heap.release(rv);
                            n
                        }
                        None => 0,
                    };
                    return Ok(Value::from_i48_unchecked(sz - 1));
                }
            } else if key != Value::from_small_str("\x00POS").unwrap()
                && key != Value::from_small_str("\x00KEYS").unwrap()
            {
                if matches!(self.heap.get(container), Some(HeapObj::ScalarCell(_))) {
                    if !self.tied_scalars.is_empty() {
                        return self.read_cell_maybe_tied(container);
                    }
                } else if let Some(tie_obj) = self.tied_arrays.get_live(container, &self.heap) {
                    let mut idx = key.to_i64(&self.heap);
                    if idx < 0 {
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                            let rv = res?;
                            idx += rv.to_i64(&self.heap);
                            self.heap.release(rv);
                        }
                    }
                    if idx < 0 {
                        return Ok(Value::UNDEF);
                    }
                    let iv = Value::from_i64(idx, &mut self.heap);
                    let res = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[iv], Context::Scalar) {
                        Some(r) => r,
                        None => Ok(Value::UNDEF),
                    };
                    self.heap.release(iv);
                    return res;
                }
            }
        }
        let dv = self.deref_lvalue_elem(v);
        self.heap.retain(dv);
        Ok(dv)
    }

    #[cold]
    #[inline(never)]
    fn deref_lvalue_owned_slow(&mut self, v: Value, id: GcId) -> VmResult<Value> {
        match self.heap.get(id) {
            Some(HeapObj::LvalueElem { .. }) => self.deref_lvalue_elem_maybe_tied(v, id),
            Some(HeapObj::LvalueSubstr { target, offset, len, is_vec }) => {
                let (t, o, l, iv) = (*target, *offset, *len, *is_vec);
                self.read_lvalue_substr(t, o, l, iv)
            }
            _ => {
                self.heap.retain_id(id);
                Ok(v)
            }
        }
    }

    #[inline]
    pub fn deref_lvalue_consume(&mut self, v: Value) -> VmResult<Value> {
        if let Some(id) = v.as_heap() {
            if matches!(
                self.heap.get(id),
                Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
            ) {
                return self.deref_lvalue_consume_slow(v, id);
            }
        }
        Ok(v)
    }

    #[cold]
    #[inline(never)]
    fn deref_lvalue_consume_slow(&mut self, v: Value, id: GcId) -> VmResult<Value> {
        match self.heap.get(id) {
            Some(HeapObj::LvalueElem { .. }) => {
                let dv = self.deref_lvalue_elem_maybe_tied(v, id)?;
                self.heap.release(v);
                Ok(dv)
            }
            Some(HeapObj::LvalueSubstr { target, offset, len, is_vec }) => {
                let (t, o, l, iv) = (*target, *offset, *len, *is_vec);
                let sv = self.read_lvalue_substr(t, o, l, iv)?;
                self.heap.release(v);
                Ok(sv)
            }
            _ => Ok(v),
        }
    }

    #[inline]
    fn invoke_native_sub(&mut self, f: NativeFn, args: &[Value], ctx: Context) -> VmResult<Value> {
        if crate::stdlib::native_wants_lvalue(f) {
            return f(self, args.to_vec(), ctx);
        }
        let has_lv = args.iter().any(|v| {
            v.as_heap()
                .and_then(|id| self.heap.get(id))
                .is_some_and(|o| matches!(o, HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }))
        });
        if !has_lv {
            return f(self, args.to_vec(), ctx);
        }
        let mut resolved = Vec::with_capacity(args.len());
        let mut temp_owned = Vec::new();
        for &v in args {
            if let Some(id) = v.as_heap() {
                if let Some(HeapObj::LvalueSubstr { target, offset, len, is_vec }) = self.heap.get(id) {
                    let (t, o, l, iv) = (*target, *offset, *len, *is_vec);
                    let sv = self.read_lvalue_substr(t, o, l, iv)?;
                    resolved.push(sv);
                    temp_owned.push(sv);
                    continue;
                }
                if !self.tied_scalars.is_empty() {
                    if let Some(HeapObj::LvalueElem { container, key, is_hash: false }) = self.heap.get(id) {
                        if key.is_undef()
                            && matches!(self.heap.get(*container), Some(HeapObj::ScalarCell(_)))
                        {
                            let cid = *container;
                            let sv = self.read_cell_maybe_tied(cid)?;
                            resolved.push(sv);
                            temp_owned.push(sv);
                            continue;
                        }
                    }
                }
            }
            resolved.push(self.deref_lvalue_elem(v));
        }
        let res = f(self, resolved, ctx);
        for tv in temp_owned {
            self.heap.release(tv);
        }
        res
    }

    #[cold]
    #[inline(never)]
    fn resolve_symbolic_scalar_cell(&mut self, name_str: &str) -> GcId {
        let legacy_owned;
        let name_str = if name_str.contains('\'') && name_str.len() > 1 {
            legacy_owned = name_str.replace('\'', "::");
            legacy_owned.as_str()
        } else {
            name_str
        };
        let normalized_owned;
        let name_str = if let Some(&b0) = name_str.as_bytes().first() {
            if (0x01..=0x1F).contains(&b0) || b0 == 0x7F {
                let mut s = String::with_capacity(name_str.len() + 1);
                s.push('^');
                s.push((b0 ^ 0x40) as char);
                s.push_str(&name_str[1..]);
                normalized_owned = s;
                normalized_owned.as_str()
            } else {
                name_str
            }
        } else {
            name_str
        };
        let (pkg, short) = if let Some(pos) = name_str.rfind("::") {
            let p = &name_str[..pos];
            let s = &name_str[pos + 2..];
            let psym = if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) };
            (psym, self.interner.intern(s))
        } else {
            (SymId::MAIN, self.interner.intern(name_str))
        };
        self.ensure_global_scalar_cell(pkg, short)
    }

    pub fn set_sub_val(&mut self, pkg: SymId, name: SymId, code: Value) {
        if name == SymId::DESTROY || name == SymId::AUTOLOAD {
            self.heap.has_any_destroy = true;
        }
        let gid = self.get_or_create_glob(pkg, name);
        // If replacing a forward-declared stub (`func_id == u32::MAX`) with a freshly defined
        // sub closure, patch the stub in place so earlier `\&sub` references (e.g. `use overload`)
        // resolve to the newly defined body, matching Perl 5 CV identity semantics.
        let old_code = match self.heap.get(gid) {
            Some(HeapObj::Glob(g)) => g.code,
            _ => None,
        };
        if let (Some(old_cid), Some(new_cid)) = (old_code.and_then(|v| v.as_heap()), code.as_heap()) {
            if old_cid != new_cid
                && self.heap.rc_of(new_cid) == 1
                && self.heap.blessed(new_cid).is_none()
                && matches!(self.heap.get(old_cid), Some(HeapObj::Closure { func_id: u32::MAX, .. }))
            {
                if let Some(HeapObj::Closure { func_id, upvalues, package }) = self.heap.get(new_cid) {
                    if *func_id != u32::MAX {
                        let (nfid, nup, npkg) = (*func_id, upvalues.clone(), *package);
                        for &u in &nup {
                            self.heap.retain_id(u);
                        }
                        let old_up = if let Some(HeapObj::Closure { func_id: ofid, upvalues: oup, package: opkg }) =
                            self.heap.get_mut(old_cid)
                        {
                            *ofid = nfid;
                            *opkg = npkg;
                            std::mem::replace(oup, nup)
                        } else {
                            nup
                        };
                        for u in old_up {
                            self.heap.release_id(u);
                        }
                        self.bump_pkg_gen(pkg);
                        return;
                    }
                }
            }
        }
        self.heap.retain(code);
        let old = if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
            g.code.replace(code)
        } else {
            None
        };
        if let Some(o) = old {
            self.heap.release(o);
        }
        self.bump_pkg_gen(pkg);
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    pub fn find_sub_in_pkg(&self, pkg: SymId, name: SymId) -> Option<Value> {
        let pkg = if pkg == SymId::EMPTY { SymId::MAIN } else { pkg };
        let &gid = self.stashes.get(&(pkg, name))?;
        match self.heap.get(gid)? {
            HeapObj::Glob(g) => g.code,
            _ => None,
        }
    }

    pub fn current_callsite_key(&self) -> (u32, usize) {
        self.frames.last().map(|f| (f.func_id, f.ip)).unwrap_or((0, 0))
    }

    pub fn has_inc(&self, key: &str) -> bool {
        if let Some(hid) = self.get_global_hash_opt(SymId::MAIN, SymId::INC) {
            if let Some(HeapObj::Hash(m)) = self.heap.get(hid) {
                return m.get_str(key).is_some_and(|v| v.is_defined(&self.heap));
            }
        }
        self.inc_loaded.contains_key(key)
    }

    pub fn set_inc(&mut self, key: &str, val: Value) {
        self.heap.retain(val);
        self.inc_loaded.insert(key.to_owned(), val);
        let hid = self.get_global_hash(SymId::MAIN, SymId::INC);
        self.heap.retain(val);
        if let Some(HeapObj::Hash(m)) = self.heap.get_mut(hid) {
            m.insert(key.to_owned(), val);
        }
    }

    #[cold]
    #[inline(never)]
    pub fn remove_inc(&mut self, key: &str) {
        if let Some(old) = self.inc_loaded.remove(key) {
            self.heap.release(old);
        }
        if let Some(hid) = self.get_global_hash_opt(SymId::MAIN, SymId::INC) {
            let old = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(hid) {
                m.remove(key)
            } else {
                None
            };
            if let Some(v) = old {
                self.heap.release(v);
            }
        }
    }

    pub fn get_sub_proto(&self, val: Value) -> Option<String> {
        if let Some((b, l)) = val.as_small_str() {
            let name = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
            return self.get_sub_proto_by_name(name);
        }
        let id = val.as_heap()?;
        match self.heap.get(id)? {
            HeapObj::Closure { func_id, .. } => {
                if (*func_id & 0x8000_0000) == 0 {
                    self.subs.get(*func_id as usize).and_then(|s| s.proto.clone())
                } else {
                    None
                }
            }
            HeapObj::Ref(tid) => self.get_sub_proto(Value::from_heap(*tid)),
            HeapObj::WeakRef(tid, gen) if self.heap.is_alive_gen(*tid, *gen) => {
                self.get_sub_proto(Value::from_heap(*tid))
            }
            HeapObj::ScalarCell(inner) => self.get_sub_proto(*inner),
            HeapObj::Str(name) => self.get_sub_proto_by_name(name),
            _ => None,
        }
    }

    fn get_sub_proto_by_name(&self, name: &str) -> Option<String> {
        let (pkg, short) = if let Some(pos) = name.rfind("::") {
            let p = &name[..pos];
            let s = &name[pos + 2..];
            let psym = if p.is_empty() {
                SymId::MAIN
            } else {
                self.interner.get(p)?
            };
            (psym, self.interner.get(s)?)
        } else {
            let ssym = self.interner.get(name)?;
            (self.current_package(), ssym)
        };
        let cv = self
            .find_sub_in_pkg(pkg, short)
            .or_else(|| self.find_sub_in_pkg(SymId::MAIN, short))?;
        self.get_sub_proto(cv)
    }

    pub fn resolve_io_id(&self, v: Value) -> Option<GcId> {
        if let Some((b, l)) = v.as_small_str() {
            let name = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
            let sym = self.interner.get(name)?;
            if let Some(&gid) = self.stashes.get(&(self.current_package(), sym)) {
                if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
                    if g.io.is_some() {
                        return g.io;
                    }
                }
            }
            if let Some(&gid) = self.stashes.get(&(SymId::MAIN, sym)) {
                if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
                    return g.io;
                }
            }
            return None;
        }
        if let Some(id) = v.as_heap() {
            match self.heap.get(id) {
                Some(HeapObj::Io(_)) => return Some(id),
                Some(HeapObj::Glob(g)) => return g.io,
                Some(HeapObj::Ref(tid)) => return self.resolve_io_id(Value::from_heap(*tid)),
                Some(HeapObj::WeakRef(tid, gen)) if self.heap.is_alive_gen(*tid, *gen) => {
                    return self.resolve_io_id(Value::from_heap(*tid));
                }
                Some(HeapObj::ScalarCell(inner)) => return self.resolve_io_id(*inner),
                Some(HeapObj::Str(name)) => {
                    if let Some(pos) = name.rfind("::") {
                        let p = &name[..pos];
                        let n = &name[pos + 2..];
                        let pkg = if p.is_empty() {
                            Some(SymId::MAIN)
                        } else {
                            self.interner.get(p)
                        };
                        if let (Some(pkg_sym), Some(name_sym)) = (pkg, self.interner.get(n)) {
                            if let Some(&gid) = self.stashes.get(&(pkg_sym, name_sym)) {
                                if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
                                    if g.io.is_some() {
                                        return g.io;
                                    }
                                }
                            }
                            if pkg_sym == SymId::MAIN
                                && matches!(name_sym, SymId::STDIN | SymId::STDOUT | SymId::STDERR)
                            {
                                return self.get_std_io(name_sym);
                            }
                        }
                    }
                    let sym = self.interner.get(name)?;
                    if let Some(&gid) = self.stashes.get(&(self.current_package(), sym)) {
                        if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
                            if g.io.is_some() {
                                return g.io;
                            }
                        }
                    }
                    if let Some(&gid) = self.stashes.get(&(SymId::MAIN, sym)) {
                        if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
                            return g.io;
                        }
                    }
                }
                _ => {}
            }
        }
        None
    }

    pub fn resolve_array_id(&self, v: Value) -> Option<GcId> {
        let id = v.as_ref_target(&self.heap).or_else(|| v.as_heap())?;
        if matches!(self.heap.get(id), Some(HeapObj::Array(_))) {
            Some(id)
        } else {
            None
        }
    }

    pub fn is_top_level_frame(&self) -> bool {
        self.frames.len() <= 1
    }

    pub fn current_args_array(&mut self) -> GcId {
        let Some(fidx) = self.frames.len().checked_sub(1) else {
            return GcId(0);
        };
        if let Some(id) = self.frame_at(fidx).args_id {
            return id;
        }
        let ab = self.frame_at(fidx).arg_base;
        let al = self.frame_at(fidx).arg_len;
        let items: Vec<Value> = self.arg_stack[ab..ab + al].to_vec();
        for &v in &items {
            self.heap.retain(v);
        }
        let aid = self.heap.alloc(HeapObj::Array(items));
        self.frames[fidx].args_id = Some(aid);
        aid
    }

    #[inline]
    pub fn bless_fast_eligible(&self) -> bool {
        self.readonly_ids.is_empty()
            && self.overloads.is_empty()
            && self.anonymized_stashes.is_empty()
    }

    #[inline]
    pub fn is_stash_anonymized(&self, pkg: SymId) -> bool {
        self.anonymized_stashes.contains(&pkg)
    }

    #[inline]
    pub fn un_anonymize_stash(&mut self, pkg: SymId) {
        self.anonymized_stashes.remove(&pkg);
    }

    #[cold]
    #[inline(never)]
    pub fn get_env_var_opt(&mut self, key: &str) -> Option<String> {
        let env_sym = self.interner.intern("ENV");
        let gid = *self.stashes.get(&(SymId::MAIN, env_sym))?;
        let hid = match self.heap.get(gid) {
            Some(HeapObj::Glob(g)) => g.hash?,
            _ => return None,
        };
        if let Some(HeapObj::Hash(m)) = self.heap.get(hid) {
            let v = m.get_str(key)?;
            if v.is_undef() {
                None
            } else {
                Some(v.to_perl_string(&self.heap, &self.interner).into_owned())
            }
        } else {
            None
        }
    }

    pub fn current_package(&self) -> SymId {
        self.frames.last().map(|f| f.package).unwrap_or(self.current_pkg)
    }

    pub fn caller_package(&self) -> SymId {
        if self.frames.len() >= 2 {
            self.frame_at(self.frames.len() - 2).package
        } else {
            self.current_package()
        }
    }

    pub fn caller_context(&self) -> Context {
        self.frames.last().map(|f| f.call_ctx).unwrap_or(Context::Void)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    pub fn err_strict_ref(&self, s: &str, kind: &str) -> String {
        format!("Can't use string (\"{}\") as a {} ref while \"strict refs\" in use at {} line {}.\n", s, kind, self.current_file(), self.current_line())
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    pub fn err_at_cur(&self, msg: &str) -> String {
        self.err_at(msg)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    pub fn err_at_cur_parts(&self, prefix: &str, arg: &str, suffix: &str) -> String {
        format!("{}{}{} at {} line {}.\n", prefix, arg, suffix, self.current_file(), self.current_line())
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn err_undef_sub(&self, pkg: SymId, name: SymId) -> String {
        format!(
            "Undefined subroutine &{}::{} called at {} line {}.\n",
            self.interner.resolve(pkg),
            self.interner.resolve(name),
            self.current_file(),
            self.current_line()
        )
    }

    pub fn current_line(&self) -> u32 {
        let Some(f) = self.frames.last() else { return 0; };
        let ip = f.ip.saturating_sub(1);
        self.subs[f.func_id as usize].lines.get(ip).copied().unwrap_or(0)
    }

    #[cold]
    #[inline(never)]
    pub fn err_at(&self, msg: &str) -> String {
        format!("{} at {} line {}.\n", msg, self.current_file(), self.current_line())
    }

    pub fn current_file(&self) -> String {
        let Some(f) = self.frames.last() else { return "-e".to_owned(); };
        let sub = &self.subs[f.func_id as usize];
        let mut file = self.interner.resolve(sub.file).to_owned();
        if !sub.file_ranges.is_empty() {
            let ip = f.ip.saturating_sub(1);
            for (pc, fname) in &sub.file_ranges {
                if (*pc as usize) <= ip {
                    file = fname.clone();
                } else {
                    break;
                }
            }
        }
        file
    }

    pub fn caller_info(&self, depth: usize) -> Option<(String, String, u32)> {
        let idx = self.frames.len().checked_sub(2 + depth)?;
        let f = &self.frames[idx];
        let sub = &self.subs[f.func_id as usize];
        let ip = f.ip.saturating_sub(1);
        let line = sub.lines.get(ip).copied().unwrap_or(0);
        let mut file = self.interner.resolve(sub.file).to_owned();
        for (pc, fname) in &sub.file_ranges {
            if (*pc as usize) <= ip {
                file = fname.clone();
            } else {
                break;
            }
        }
        Some((self.interner.resolve(f.package).to_owned(), file, line))
    }

    pub fn caller_warnings_mask(&self, depth: usize) -> u32 {
        let Some(idx) = self.frames.len().checked_sub(1 + depth) else {
            return 0;
        };
        let f = &self.frames[idx];
        let mut mask = f.warnings_mask;
        if self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap) {
            mask |= warn_flags::ALL;
        }
        mask
    }

    pub fn snapshot_live_hints(&mut self) -> (i64, Vec<(String, Value)>) {
        let h_sym = self.interner.intern("^H");
        let bits = self.get_global_scalar(SymId::MAIN, h_sym).to_i64(&self.heap);
        let entries = if let Some(hid) = self.get_global_hash_opt(SymId::MAIN, h_sym) {
            match self.heap.get(hid) {
                Some(HeapObj::Hash(m)) => m.entries_vec(),
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };
        for (_, v) in &entries {
            self.heap.retain(*v);
        }
        (bits, entries)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn clear_live_hints_only(&mut self) {
        let h_sym = self.interner.intern("^H");
        self.set_global_scalar(SymId::MAIN, h_sym, Value::ZERO);
        if let Some(hid) = self.get_global_hash_opt(SymId::MAIN, h_sym) {
            let old = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(hid) {
                let drained = m.entries_vec();
                *m = PerlHash::new();
                drained
            } else {
                Vec::new()
            };
            for (_, ov) in old {
                self.heap.release(ov);
            }
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn restore_require_compile_hints_before_run(&mut self) {
        let pending = self
            .require_compile_hints
            .as_mut()
            .and_then(|stk| stk.last_mut().and_then(|slot| slot.take()));
        if let Some(saved) = pending {
            self.restore_live_hints_inner(saved);
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn restore_live_hints_inner(&mut self, saved: (i64, Vec<(String, Value)>)) {
        let (bits, entries) = saved;
        let h_sym = self.interner.intern("^H");
        let bv = Value::from_i64(bits, &mut self.heap);
        self.set_global_scalar(SymId::MAIN, h_sym, bv);
        self.heap.release(bv);
        let hid = self.get_global_hash(SymId::MAIN, h_sym);
        let old = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(hid) {
            let drained = m.entries_vec();
            *m = PerlHash::new();
            for (k, v) in entries {
                m.insert(k, v);
            }
            drained
        } else {
            for (_, v) in entries {
                self.heap.release(v);
            }
            Vec::new()
        };
        for (_, ov) in old {
            self.heap.release(ov);
        }
    }

    pub fn save_and_clear_live_hints(&mut self) -> (i64, Vec<(String, Value)>) {
        const REQUIRE_HINT_SENTINEL: i64 = 1i64 << 62;
        let saved = self.snapshot_live_hints();
        let mut cloned_entries = Vec::with_capacity(saved.1.len());
        for (k, v) in &saved.1 {
            self.heap.retain(*v);
            cloned_entries.push((k.clone(), *v));
        }
        self.require_compile_hints
            .get_or_insert_with(|| Box::new(Vec::new()))
            .push(Some((saved.0 & !REQUIRE_HINT_SENTINEL, cloned_entries)));
        self.clear_live_hints_only();
        (saved.0 | REQUIRE_HINT_SENTINEL, saved.1)
    }

    pub fn restore_and_release_live_hints(&mut self, saved: (i64, Vec<(String, Value)>)) {
        const REQUIRE_HINT_SENTINEL: i64 = 1i64 << 62;
        if (saved.0 & REQUIRE_HINT_SENTINEL) != 0 {
            let popped = self
                .require_compile_hints
                .as_mut()
                .and_then(|stk| stk.pop());
            if let Some(stk) = self.require_compile_hints.as_ref() {
                if stk.is_empty() {
                    self.require_compile_hints = None;
                }
            }
            match popped {
                Some(None) => {
                    // Already restored before required file's runtime body executed;
                    // preserve any runtime modifications to $^H / %^H.
                    for (_, v) in saved.1 {
                        self.heap.release(v);
                    }
                    return;
                }
                Some(Some(unused)) => {
                    for (_, v) in unused.1 {
                        self.heap.release(v);
                    }
                }
                None => {}
            }
            self.restore_live_hints_inner((saved.0 & !REQUIRE_HINT_SENTINEL, saved.1));
            return;
        }
        self.restore_live_hints_inner(saved);
    }

    fn release_hint_snapshot(&mut self, snap: (i64, Vec<(String, Value)>)) {
        for (_, v) in snap.1 {
            self.heap.release(v);
        }
    }

    fn set_hint_snapshot(&mut self, idx: usize, snap: (i64, Vec<(String, Value)>)) {
        if idx >= self.hint_snapshots.len() {
            self.hint_snapshots.resize_with(idx + 1, || (0, Vec::new()));
        }
        let old = std::mem::replace(&mut self.hint_snapshots[idx], snap);
        self.release_hint_snapshot(old);
    }

    fn frame_hint_slot(&self, frame_idx: usize) -> Option<u32> {
        let f = self.frames.get(frame_idx)?;
        let sub = self.subs.get(f.func_id as usize)?;
        let cur_pc = f.ip.saturating_sub(1) as u32;
        sub.hint_ranges
            .iter()
            .rev()
            .find(|&&(pc, _)| pc <= cur_pc)
            .map(|&(_, slot)| slot)
    }

    fn apply_hint_snapshot_to_live(&mut self, slot: u32) {
        let Some((bits, entries)) = self.hint_snapshots.get(slot as usize) else {
            return;
        };
        let bits = *bits;
        let cloned: Vec<(String, Value)> = entries.clone();
        for (_, v) in &cloned {
            self.heap.retain(*v);
        }
        self.restore_and_release_live_hints((bits, cloned));
    }

    #[cold]
    #[inline(never)]
    fn handle_parse_error_with_begins(
        &mut self,
        err: String,
        partial_stmts: Vec<crate::ast::Stmt>,
        file_name: &str,
        pkg: SymId,
        warn_on: bool,
    ) -> VmResult<Value> {
        let begins: Vec<crate::ast::Stmt> = partial_stmts
            .into_iter()
            .filter(|s| matches!(&s.kind, crate::ast::StmtKind::PhaseBlock { phase, .. } if phase == "BEGIN"))
            .collect();
        if !begins.is_empty() {
            let bprog = crate::ast::Program {
                stmts: begins,
                data_section: None,
                typed_my_classes: Vec::new(),
                typed_field_checks: Vec::new(),
                lex_warnings: Vec::new(),
                has_format: false,
                has_tie_or_overload: false,
                needs_phase_lexical_scan: true,
            };
            let bcomp = Compiler::new(&mut self.interner, file_name);
            if let Ok(bc) = bcomp.compile_program_with_warnings(&bprog, pkg, warn_on) {
                let boff = self.subs.len() as u32;
                for mut sub in bc.subs {
                    sub.id += boff;
                    for p in &mut sub.sub_protos { *p += boff; }
                    sub.const_str_vals.reserve(sub.const_strs.len());
                    for s in &sub.const_strs {
                        let v = if let Some(ss) = Value::from_small_str(s) {
                            ss
                        } else {
                            let id = self.heap.alloc(HeapObj::Str(s.clone()));
                            self.heap.retain_id(id);
                            Value::from_heap(id)
                        };
                        sub.const_str_vals.push(v);
                    }
                    self.subs.push(sub);
                }
                for bid in bc.begin_ids {
                    let _ = self.exec_func(bid + boff, Vec::new(), Vec::new(), Context::Void);
                }
            }
        }
        let trimmed = err.trim_end();
        let formatted = if let Some(lstr) = trimmed.strip_prefix("Unexpected token Eof at line ") {
            format!("syntax error at {} line {}, at EOF\n", file_name, lstr.trim())
        } else if let Some(before_got) = trimmed.strip_suffix(", got Eof") {
            if let Some((_, lstr)) = before_got.rsplit_once(" at line ") {
                format!("syntax error at {} line {}, at EOF\n", file_name, lstr.trim())
            } else {
                err
            }
        } else {
            err
        };
        let die_handler = match self.heap.get(self.sig_hash_id) {
            Some(HeapObj::Hash(m)) => m.get_str("__DIE__").filter(|v| v.is_defined(&self.heap)),
            _ => None,
        };
        if let Some(handler) = die_handler {
            self.heap.retain(handler);
            let msg_v = self.heap.alloc_str(formatted.clone());
            let hres = self.call_value(handler, vec![msg_v], Context::Void);
            self.heap.release(msg_v);
            self.heap.release(handler);
            if let Err(ref e) = hres {
                if e.starts_with("\x00EXIT:") && self.frames.is_empty() {
                    return Ok(Value::from_i48_unchecked(self.requested_exit.unwrap_or(0) as i64));
                }
            }
            hres?;
        }
        Err(formatted)
    }

    #[cold]
    #[inline(never)]
    pub fn set_live_hint_str(&mut self, key: &str, val: Option<&str>) {
        let h_sym = self.interner.intern("^H");
        let hid = self.get_global_hash(SymId::MAIN, h_sym);
        let nv = val.map(|s| self.heap.alloc_str(s.to_owned()));
        let old = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(hid) {
            if let Some(v) = nv {
                m.insert(key.to_owned(), v)
            } else {
                m.remove(key)
            }
        } else {
            if let Some(v) = nv {
                self.heap.release(v);
            }
            None
        };
        if let Some(ov) = old {
            self.heap.release(ov);
        }
    }

    #[cold]
    #[inline(never)]
    pub fn get_live_hint_str(&mut self, key: &str) -> Option<String> {
        let h_sym = self.interner.intern("^H");
        let hid = self.get_global_hash_opt(SymId::MAIN, h_sym)?;
        match self.heap.get(hid) {
            Some(HeapObj::Hash(m)) => m
                .get_str(key)
                .filter(|v| v.is_defined(&self.heap))
                .map(|v| v.to_perl_string(&self.heap, &self.interner).into_owned()),
            _ => None,
        }
    }

    #[cold]
    #[inline(never)]
    pub fn current_frame_hint_str(&self, key: &str) -> Option<String> {
        let fidx = self.frames.len().checked_sub(1)?;
        let slot = self.frame_hint_slot(fidx)?;
        let (_, entries) = self.hint_snapshots.get(slot as usize)?;
        entries
            .iter()
            .find(|(k, _)| k == key)
            .filter(|(_, v)| v.is_defined(&self.heap))
            .map(|(_, v)| v.to_perl_string(&self.heap, &self.interner).into_owned())
    }

    #[cold]
    #[inline(never)]
    fn caller_hints_at(&mut self, depth: usize) -> (i64, Value) {
        let Some(caller_idx) = self.frames.len().checked_sub(2 + depth) else {
            return (0, Value::UNDEF);
        };
        let Some(slot) = self.frame_hint_slot(caller_idx) else {
            return (0, Value::UNDEF);
        };
        let Some((bits, entries)) = self.hint_snapshots.get(slot as usize) else {
            return (0, Value::UNDEF);
        };
        let bits = *bits;
        if entries.is_empty() {
            return (bits, Value::UNDEF);
        }
        let mut h = PerlHash::new();
        let cloned: Vec<(String, Value)> = entries.clone();
        for (k, v) in cloned {
            self.heap.retain(v);
            h.insert(k, v);
        }
        let hid = self.heap.alloc(HeapObj::Hash(h));
        let rv = self.heap.alloc_ref(hid);
        self.heap.release_id(hid);
        (bits, rv)
    }

    #[cold]
    #[inline(never)]
    fn populate_db_args(&mut self, depth: usize) -> VmResult<()> {
        let Some(caller_idx) = self.frames.len().checked_sub(2 + depth) else {
            return Ok(());
        };
        let Some((cf_args_id, cf_arg_base, cf_arg_orig_base, cf_arg_len)) = self
            .frames
            .get(caller_idx + 1)
            .map(|cf| (cf.args_id, cf.arg_base, cf.arg_orig_base, cf.arg_len))
        else {
            return Ok(());
        };
        let orig_arg_len = cf_arg_base.saturating_sub(cf_arg_orig_base) + cf_arg_len;
        let db_pkg = self.interner.intern("DB");
        let args_sym = self.interner.intern("args");
        let aid = self.get_global_array(db_pkg, args_sym);
        if self.tied_arrays.get_live(aid, &self.heap).is_some() {
            return Err(self.err_at("Cannot set tied @DB::args"));
        }
        let frame_args: Vec<Value> = if let Some(aid) = cf_args_id {
            let arr_vals: Vec<Value> = match self.heap.get(aid) {
                Some(HeapObj::Array(a)) => a.iter().map(|&v| self.deref_lvalue_elem(v)).collect(),
                _ => Vec::new(),
            };
            if arr_vals.is_empty() && orig_arg_len > 0 && cf_arg_orig_base + orig_arg_len <= self.arg_stack.len() {
                self.arg_stack[cf_arg_orig_base..cf_arg_orig_base + orig_arg_len]
                    .iter()
                    .map(|&v| self.deref_lvalue_elem(v))
                    .collect()
            } else {
                arr_vals
            }
        } else if orig_arg_len > 0 && cf_arg_orig_base + orig_arg_len <= self.arg_stack.len() {
            self.arg_stack[cf_arg_orig_base..cf_arg_orig_base + orig_arg_len]
                .iter()
                .map(|&v| self.deref_lvalue_elem(v))
                .collect()
        } else {
            Vec::new()
        };
        for &av in &frame_args {
            self.heap.retain(av);
        }
        let old = if let Some(HeapObj::Array(a)) = self.heap.get_mut(aid) {
            std::mem::replace(a, frame_args)
        } else {
            frame_args
        };
        for ov in old {
            if ov.is_heap() {
                self.heap.release(ov);
            }
        }
        if !self.heap.pending_destroys.is_empty() {
            self.drain_destroys();
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    pub fn apply_perl_env(&self, cmd: &mut Command) {
        if let Some(env_id) = self.get_global_hash_opt(SymId::MAIN, SymId::ENV) {
            if let Some(HeapObj::Hash(m)) = self.heap.get(env_id) {
                cmd.env_clear();
                for (k, v) in m.entries_vec() {
                    if v.is_defined(&self.heap) {
                        let vs = v.to_perl_string(&self.heap, &self.interner);
                        cmd.env(k, vs.as_ref());
                    }
                }
            }
        }
    }

    pub fn set_stdin_bytes(&mut self, bytes: Vec<u8>) {
        let stdin_id = self
            .heap
            .alloc(HeapObj::Io(Box::new(IoObj::from_in_memory_read(bytes))));
        self.set_glob_io(SymId::MAIN, SymId::STDIN, stdin_id);
        self.heap.release_id(stdin_id);
        if let Some(old_io) = self.argv_io.take() {
            self.heap.release_id(old_io);
        }
        self.clear_glob_io(SymId::MAIN, SymId::ARGV);
    }

    pub fn write_stderr(&mut self, data: &[u8]) -> VmResult<()> {
        if let Some(ref mut buf) = self.capture_stderr {
            if let Some(limit) = self.max_output_bytes {
                if buf.len().saturating_add(data.len()) > limit {
                    return Err("Output limit exceeded (2 MB)\n".to_owned());
                }
            }
            buf.extend_from_slice(data);
            return Ok(());
        }
        if !self.tied_handles.is_empty() && !self.in_tied_stderr {
            if self.try_write_tied_stderr(data)? {
                return Ok(());
            }
        }
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(data);
        Ok(())
    }

    pub fn write_to_handle(&mut self, fh: Option<Value>, data: &[u8]) -> VmResult<()> {
        let _ = self.write_to_handle_checked(fh, data)?;
        Ok(())
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    pub fn write_to_handle_checked(&mut self, fh: Option<Value>, data: &[u8]) -> VmResult<bool> {
        let target_io = if let Some(fh_v) = fh {
            self.resolve_io_id(fh_v)
        } else if self.selected_fh.is_some() {
            self.selected_fh
        } else if let Some(&gid) = self.stashes.get(&(SymId::MAIN, SymId::STDOUT)) {
            match self.heap.get(gid) {
                Some(HeapObj::Glob(g)) => match g.io {
                    Some(io_id) => Some(io_id),
                    None => {
                        crate::builtins::set_os_errno(self, 9);
                        return Ok(false);
                    }
                },
                _ => None,
            }
        } else {
            None
        };
        if let Some(io_id) = target_io {
            enum TargetKind {
                Stdout,
                Stderr,
                Other,
            }
            let kind = match self.heap.get(io_id) {
                Some(HeapObj::Io(io)) => match io.inner {
                    IoInner::Stdout => TargetKind::Stdout,
                    IoInner::Stderr => TargetKind::Stderr,
                    _ => TargetKind::Other,
                },
                _ => TargetKind::Stdout,
            };
            match kind {
                TargetKind::Stdout => {}
                TargetKind::Stderr => {
                    self.write_stderr(data)?;
                    return Ok(true);
                }
                TargetKind::Other => {
                    let mut write_err: Option<i32> = None;
                    let sync = if let Some(HeapObj::Io(io)) = self.heap.get_mut(io_id) {
                        if let Err(e) = io.write_bytes(data) {
                            write_err = Some(e.raw_os_error().unwrap_or(32));
                        }
                        if let IoInner::InMemoryWrite(ref buf, Some(cell_id)) = io.inner {
                            Some((cell_id, String::from_utf8_lossy(buf).into_owned()))
                        } else if let IoInner::InMemoryRw(ref cursor, Some(cell_id)) = io.inner {
                            Some((cell_id, String::from_utf8_lossy(cursor.get_ref()).into_owned()))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(eno) = write_err {
                        crate::builtins::set_os_errno(self, eno);
                        return Ok(false);
                    }
                    if let Some((cell_id, data_str)) = sync {
                        let sv = self.heap.alloc_str(data_str);
                        self.heap.cell_set(cell_id, sv);
                        self.heap.release(sv);
                    }
                    return Ok(true);
                }
            }
        }
        if let Some(ref mut buf) = self.capture_stdout {
            if let Some(limit) = self.max_output_bytes {
                if buf.len().saturating_add(data.len()) > limit {
                    return Err("Output limit exceeded (2 MB)\n".to_owned());
                }
            }
            buf.extend_from_slice(data);
            return Ok(true);
        }
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(data);
        Ok(true)
    }

    #[inline]
    pub fn num_to_value(&mut self, n: f64) -> Value {
        if n.is_finite() && n.fract() == 0.0 && n >= INT48_MIN as f64 && n <= INT48_MAX as f64 {
            Value::from_i48_unchecked(n as i64)
        } else {
            Value::from_f64(n)
        }
    }

    #[inline]
    pub fn next_rand(&mut self) -> f64 {
        if !self.rng_seeded {
            self.rng_seeded = true;
            let seed = crate::platform::unix_time_nanos()
                ^ ((crate::platform::process_id() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            self.rng_state = ((seed & 0xFFFF_FFFF) << 16) | 0x330E;
        }
        // POSIX drand48 (matches Perl 5 Perl_drand48 bit-for-bit)
        self.rng_state = (self.rng_state.wrapping_mul(0x5DEECE66D).wrapping_add(0xB)) & 0xFFFF_FFFF_FFFF;
        (self.rng_state as f64) / ((1u64 << 48) as f64)
    }

    // =========================================================================
    // Method Resolution + Inline Cache
    // =========================================================================

    pub fn linear_isa_checked(&mut self, pkg: SymId, force_c3: Option<bool>) -> VmResult<Vec<SymId>> {
        let use_c3 = force_c3.unwrap_or_else(|| self.mro_c3_pkgs.contains(&pkg));
        if use_c3 {
            let mut visiting = FxHashSet::default();
            if let Some(mut order) = self.c3_mro_no_univ(pkg, &mut visiting) {
                if !order.contains(&SymId::UNIVERSAL) {
                    order.push(SymId::UNIVERSAL);
                }
                return Ok(order);
            }
            return Err(format!(
                "Inconsistent hierarchy during C3 merge of class '{}'",
                self.interner.resolve(pkg)
            ));
        }
        let mut order = Vec::new();
        let mut visited = FxHashSet::default();
        self.dfs_mro(pkg, &mut order, &mut visited);
        self.dfs_mro(SymId::UNIVERSAL, &mut order, &mut visited);
        Ok(order)
    }

    pub fn pkg_gen_epoch(&self) -> u64 {
        self.isa_epoch.saturating_add(1)
    }

    pub fn all_known_packages(&self) -> Vec<SymId> {
        let mut pkgs: FxHashSet<SymId> = FxHashSet::default();
        for &(pkg, _) in self.stashes.keys() {
            pkgs.insert(pkg);
        }
        pkgs.into_iter().collect()
    }

    pub fn linear_isa_c3(&mut self, pkg: SymId) -> Vec<SymId> {
        let mut visiting = FxHashSet::default();
        if let Some(mut order) = self.c3_mro_no_univ(pkg, &mut visiting) {
            if !order.contains(&SymId::UNIVERSAL) {
                order.push(SymId::UNIVERSAL);
            }
            return order;
        }
        self.linear_isa(pkg)
    }

    pub fn linear_isa(&mut self, pkg: SymId) -> Vec<SymId> {
        if self.mro_c3_pkgs.contains(&pkg) {
            let mut visiting = FxHashSet::default();
            if let Some(mut order) = self.c3_mro_no_univ(pkg, &mut visiting) {
                if !order.contains(&SymId::UNIVERSAL) {
                    order.push(SymId::UNIVERSAL);
                }
                return order;
            }
        }
        let mut order = Vec::new();
        let mut visited = FxHashSet::default();
        self.dfs_mro(pkg, &mut order, &mut visited);
        self.dfs_mro(SymId::UNIVERSAL, &mut order, &mut visited);
        order
    }

    fn direct_isa_parents(&mut self, pkg: SymId) -> Vec<SymId> {
        let mut isa_id_opt = self.get_global_array_opt(pkg, SymId::ISA);
        if isa_id_opt.is_none() && !self.stash_alias_groups.is_empty() {
            let pkg_str = self.interner.resolve(pkg).to_owned();
            for alt in self.stash_equiv_names(&pkg_str) {
                if alt != pkg_str {
                    let alt_sym = self.interner.intern(&alt);
                    if let Some(aid) = self.get_global_array_opt(alt_sym, SymId::ISA) {
                        isa_id_opt = Some(aid);
                        break;
                    }
                }
            }
        }
        let Some(isa_id) = isa_id_opt else {
            return Vec::new();
        };
        let names: Vec<String> = match self.heap.get(isa_id) {
            Some(HeapObj::Array(arr)) => arr
                .iter()
                .map(|v| v.to_perl_string(&self.heap, &self.interner).into_owned())
                .collect(),
            _ => return Vec::new(),
        };
        names
            .into_iter()
            .map(|s| {
                if s.is_empty() {
                    SymId::MAIN
                } else {
                    self.interner.intern(&s)
                }
            })
            .collect()
    }

    fn c3_mro_no_univ(&mut self, pkg: SymId, visiting: &mut FxHashSet<SymId>) -> Option<Vec<SymId>> {
        if !visiting.insert(pkg) {
            return None;
        }
        let parents = self.direct_isa_parents(pkg);
        if parents.is_empty() {
            visiting.remove(&pkg);
            return Some(vec![pkg]);
        }
        let mut lists: Vec<Vec<SymId>> = Vec::with_capacity(parents.len() + 1);
        for &p in &parents {
            lists.push(self.c3_mro_no_univ(p, visiting)?);
        }
        lists.push(parents);
        visiting.remove(&pkg);

        let mut result = vec![pkg];
        loop {
            lists.retain(|l| !l.is_empty());
            if lists.is_empty() {
                break;
            }
            let mut chosen = None;
            for list in &lists {
                let cand = list[0];
                let in_tail = lists.iter().any(|other| other.len() > 1 && other[1..].contains(&cand));
                if !in_tail {
                    chosen = Some(cand);
                    break;
                }
            }
            let head = chosen?;
            result.push(head);
            for list in &mut lists {
                if list.first() == Some(&head) {
                    list.remove(0);
                }
            }
        }
        Some(result)
    }

    fn check_isa_recursion_dfs(
        &mut self,
        pkg: SymId,
        in_stack: &mut FxHashSet<SymId>,
        visited: &mut FxHashSet<SymId>,
    ) -> VmResult<()> {
        if !in_stack.insert(pkg) {
            return Err(format!(
                "Recursive inheritance detected in package '{}'\n",
                self.interner.resolve(pkg)
            ));
        }
        if visited.insert(pkg) {
            let parents = self.direct_isa_parents(pkg);
            for p in parents {
                self.check_isa_recursion_dfs(p, in_stack, visited)?;
            }
        }
        in_stack.remove(&pkg);
        Ok(())
    }

    fn on_isa_mutated(&mut self, aid: GcId) -> VmResult<()> {
        if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&aid) {
            self.isa_epoch += 1;
            if let Some(pkgs) = self.isa_array_pkgs.get(&aid).cloned() {
                for p in pkgs {
                    self.bump_pkg_gen(p);
                    self.check_isa_recursion(p)?;
                }
            }
        }
        Ok(())
    }

    fn check_isa_recursion(&mut self, pkg: SymId) -> VmResult<()> {
        let mut in_stack = FxHashSet::default();
        let mut visited = FxHashSet::default();
        self.check_isa_recursion_dfs(pkg, &mut in_stack, &mut visited)
    }

    fn dfs_mro(&mut self, pkg: SymId, order: &mut Vec<SymId>, visited: &mut FxHashSet<SymId>) {
        if !visited.insert(pkg) {
            return;
        }
        order.push(pkg);
        let parents = self.direct_isa_parents(pkg);
        for p in parents {
            self.dfs_mro(p, order, visited);
        }
    }

    fn lookup_method(&mut self, pkg: SymId, method: SymId, skip_self: bool) -> Option<(SubEntry, bool, SymId)> {
        if !self.universal_loaded
            && (pkg == SymId::UNIVERSAL
                || method == SymId::ISA_METHOD
                || method == SymId::CAN
                || method == SymId::DOES
                || self.interner.resolve(method) == "VERSION")
        {
            self.ensure_universal_loaded();
        }
        if !skip_self {
            if self.method_ic16_epoch == self.isa_epoch {
                let slot = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
                let (cp, cm, cfid, owner_pkg, code_cid) = self.method_ic16[slot];
                if cp == pkg && cm == method && cfid != u32::MAX {
                    let upvalues = if code_cid == GcId(0) {
                        Vec::new()
                    } else if let Some(HeapObj::Closure { upvalues, .. }) = self.heap.get(code_cid) {
                        upvalues.clone()
                    } else {
                        Vec::new()
                    };
                    return Some((SubEntry::Perl { func_id: cfid, upvalues }, false, owner_pkg));
                }
            }
            if let Some(cached) = self.method_ic.get(&(pkg, method)) {
                if cached.epoch == self.isa_epoch {
                    let res = (cached.entry.clone(), cached.is_autoload, cached.owner_pkg);
                    let cid = cached.code_cid;
                    if let SubEntry::Perl { func_id, .. } = res.0 {
                        self.record_method_ic16(pkg, method, func_id, res.2, cid);
                    }
                    return Some(res);
                }
            }
        }

        if !skip_self {
            if let Some(code_val) = self.find_sub_in_pkg(pkg, method) {
                let entry = self.sub_entry_from_value(code_val)?;
                if let SubEntry::Perl { func_id: fid_c, ref upvalues } = entry {
                    let cid = if upvalues.is_empty() {
                        GcId(0)
                    } else {
                        code_val.as_heap().unwrap_or(GcId(0))
                    };
                    self.record_method_ic16(pkg, method, fid_c, pkg, cid);
                } else if matches!(entry, SubEntry::Native(_) | SubEntry::Constant(_) | SubEntry::ConstantList(_)) {
                    self.method_ic.insert(
                        (pkg, method),
                        CachedMethod {
                            epoch: self.isa_epoch,
                            entry: entry.clone(),
                            is_autoload: false,
                            owner_pkg: pkg,
                            code_cid: GcId(0),
                        },
                    );
                }
                return Some((entry, false, pkg));
            }
        }

        let mro = self.linear_isa(pkg);
        let start = if skip_self { 1 } else { 0 };
        let is_import_method = matches!(self.interner.resolve(method), "import" | "unimport");
        for &cls in &mro[start.min(mro.len())..] {
            if is_import_method && cls == SymId::UNIVERSAL && pkg != SymId::UNIVERSAL {
                continue;
            }
            if let Some(code_val) = self.find_sub_in_pkg(cls, method) {
                let entry = self.sub_entry_from_value(code_val)?;
                if !skip_self {
                    if let SubEntry::Perl { func_id: fid_c, ref upvalues } = entry {
                        let cid = if upvalues.is_empty() {
                            GcId(0)
                        } else {
                            code_val.as_heap().unwrap_or(GcId(0))
                        };
                        if method != self.next_method_sym && method != self.maybe_next_method_sym {
                            if self.method_ic16_epoch != self.isa_epoch {
                                self.method_ic16 = [(SymId::EMPTY, SymId::EMPTY, u32::MAX, SymId::EMPTY, GcId(0)); 16];
                                self.method_ic16_epoch = self.isa_epoch;
                            }
                            let slot = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
                            let existing = self.method_ic16[slot];
                            self.method_ic16[slot] = (pkg, method, fid_c, cls, cid);
                            if !(existing.2 == u32::MAX || (existing.0 == pkg && existing.1 == method)) {
                                self.method_ic.insert(
                                    (pkg, method),
                                    CachedMethod {
                                        epoch: self.isa_epoch,
                                        entry: entry.clone(),
                                        is_autoload: false,
                                        owner_pkg: cls,
                                        code_cid: cid,
                                    },
                                );
                            }
                        }
                    } else if matches!(entry, SubEntry::Native(_) | SubEntry::Constant(_) | SubEntry::ConstantList(_)) {
                        self.method_ic.insert(
                            (pkg, method),
                            CachedMethod {
                                epoch: self.isa_epoch,
                                entry: entry.clone(),
                                is_autoload: false,
                                owner_pkg: cls,
                                code_cid: GcId(0),
                            },
                        );
                    }
                }
                return Some((entry, false, cls));
            }
        }

        // Fall back to AUTOLOAD
        for &cls in &mro[start.min(mro.len())..] {
            if let Some(code_val) = self.find_sub_in_pkg(cls, SymId::AUTOLOAD) {
                let entry = self.sub_entry_from_value(code_val)?;
                return Some((entry, true, cls));
            }
        }
        None
    }

    fn sub_entry_from_value(&self, val: Value) -> Option<SubEntry> {
        let id = val.as_heap()?;
        if let Some(HeapObj::Closure { func_id, upvalues, .. }) = self.heap.get(id) {
            if *func_id == u32::MAX {
                return Some(SubEntry::Native(undef_sub_stub));
            }
            if (*func_id & 0x8000_0000) != 0 {
                let idx = (*func_id & 0x7FFF_FFFF) as usize;
                return self.native_entries.get(idx).cloned();
            }
            return Some(SubEntry::Perl {
                func_id: *func_id,
                upvalues: upvalues.clone(),
            });
        }
        None
    }

    // =========================================================================
    // Calling & Deterministic DESTROY Draining
    // =========================================================================

    #[inline]
    pub fn ensure_builtin_pkg_loaded(&mut self, pkg: SymId) {
        if pkg == self.utf8_sym && !self.utf8_loaded {
            self.utf8_loaded = true;
            let _ = crate::stdlib::load_module(self, "utf8", false, None, SymId::MAIN);
        } else if pkg == self.re_sym && !self.re_loaded {
            self.re_loaded = true;
            let _ = crate::stdlib::load_module(self, "re", false, None, SymId::MAIN);
        } else if pkg == SymId::UNIVERSAL && !self.universal_loaded {
            self.ensure_universal_loaded();
        } else if pkg.0 >= 101 && self.interner.resolve(pkg) == "Internals" {
            self.ensure_internals_loaded(pkg);
        } else if pkg.0 >= 101 && self.interner.resolve(pkg) == "DynaLoader" {
            self.ensure_dynaloader_loaded(pkg);
        } else if pkg.0 >= 101 && self.interner.resolve(pkg) == "Tie::Hash::NamedCapture" {
            let _ = crate::stdlib::require_module(self, "Tie::Hash::NamedCapture");
        }
    }

    #[cold]
    #[inline(never)]
    fn ensure_internals_loaded(&mut self, int_pkg: SymId) {
        let sv_ro = self.interner.intern("SvREADONLY");
        if self.find_sub_in_pkg(int_pkg, sv_ro).is_some() {
            return;
        }
        self.register_native_sub(int_pkg, sv_ro, |vm, args, _ctx| {
            let Some(&target) = args.first() else {
                return Err(vm.err_at_cur("Usage: Internals::SvREADONLY(SCALAR[, ON])"));
            };
            if args.len() > 2 || target.as_ref_target(&vm.heap).is_none() {
                return Err(vm.err_at_cur("Usage: Internals::SvREADONLY(SCALAR[, ON])"));
            }
            let id = target.as_ref_target(&vm.heap).unwrap();
            let lv_hash_key = match vm.heap.get(id) {
                Some(HeapObj::LvalueElem { container, key, is_hash: true }) => {
                    let c = *container;
                    let ks = key.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    Some((c, vm.heap.gen_of(c), ks))
                }
                _ => None,
            };
            if let Some((c, g, ks)) = lv_hash_key {
                if let Some(&flag) = args.get(1) {
                    if flag.is_truthy(&vm.heap) {
                        vm.readonly_hash_keys.insert((c, g, ks.clone()));
                    } else {
                        vm.readonly_hash_keys.remove(&(c, g, ks.clone()));
                    }
                }
                return Ok(if vm.readonly_hash_keys.contains(&(c, g, ks)) {
                    Value::ONE
                } else {
                    Value::FALSE
                });
            }
            if let Some(&flag) = args.get(1) {
                let want_ro = flag.is_truthy(&vm.heap);
                let is_const_singleton = Some(id) == vm.sv_undef_cell
                    || Some(id) == vm.sv_yes_cell
                    || Some(id) == vm.sv_no_cell;
                if !is_const_singleton || want_ro {
                    vm.set_readonly(id, want_ro);
                }
            }
            Ok(if vm.is_readonly(id) { Value::ONE } else { Value::FALSE })
        });
        let sv_rc = self.interner.intern("SvREFCNT");
        self.register_native_sub(int_pkg, sv_rc, |vm, args, _ctx| {
            let Some(&target) = args.first() else {
                return Err(vm.err_at_cur("Usage: Internals::SvREFCNT(SCALAR[, REFCOUNT])"));
            };
            let Some(id) = target.as_blessable_or_target(&vm.heap) else {
                return Err(vm.err_at_cur("Usage: Internals::SvREFCNT(SCALAR[, REFCOUNT])"));
            };
            if args.len() > 2 {
                return Err(vm.err_at_cur("Usage: Internals::SvREFCNT(SCALAR[, REFCOUNT])"));
            }
            let rc = vm.heap.effective_refcnt(id) as i64;
            Ok(Value::from_i48_unchecked(rc.max(1)))
        });
        let hv_cp = self.interner.intern("hv_clear_placeholders");
        self.register_native_sub(int_pkg, hv_cp, |vm, args, _ctx| {
            let is_hash_ref = args.len() == 1
                && args[0]
                    .as_ref_target(&vm.heap)
                    .is_some_and(|id| matches!(vm.heap.get(id), Some(HeapObj::Hash(_))));
            if !is_hash_ref {
                return Err(vm.err_at_cur("Usage: Internals::hv_clear_placeholders(hv)"));
            }
            Ok(Value::UNDEF)
        });
        let gcwd = self.interner.intern("getcwd");
        self.register_native_sub(int_pkg, gcwd, |vm, _args, _ctx| {
            match std::env::current_dir() {
                Ok(p) => Ok(vm.heap.alloc_str(p.to_string_lossy().into_owned())),
                Err(_) => Ok(Value::UNDEF),
            }
        });
    }

    #[cold]
    #[inline(never)]
    fn ensure_dynaloader_loaded(&mut self, dl_pkg: SymId) {
        let boot_sym = self.interner.intern("boot_DynaLoader");
        if self.find_sub_in_pkg(dl_pkg, boot_sym).is_some() {
            return;
        }
        self.register_native_sub(dl_pkg, boot_sym, |_vm, _args, _ctx| Ok(Value::ONE));
    }

    pub fn call_named_sub(&mut self, pkg: SymId, name: SymId, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
        self.ensure_builtin_pkg_loaded(pkg);
        if let Some(code_val) = self.find_sub_in_pkg(pkg, name) {
            return self.call_value(code_val, args, ctx);
        }
        if let Some(code_val) = self.find_sub_in_pkg(SymId::CORE, name) {
            return self.call_value(code_val, args, ctx);
        }
        // Check package AUTOLOAD
        if let Some(al) = self.find_sub_in_pkg(pkg, SymId::AUTOLOAD) {
            let full = format!("{}::{}", self.interner.resolve(pkg), self.interner.resolve(name));
            let sv = self.heap.alloc_str(full);
            self.set_global_scalar(pkg, SymId::AUTOLOAD, sv);
            self.heap.release(sv);
            return self.call_value(al, args, ctx);
        }
        Err(self.err_undef_sub(pkg, name))
    }

    pub fn call_value(&mut self, callee: Value, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
        let (func_id, upvalues) = match callee.as_heap().and_then(|cid| self.heap.get(cid)) {
            Some(HeapObj::Closure { func_id, upvalues, .. }) => (*func_id, upvalues.clone()),
            Some(HeapObj::Glob(g)) => {
                if let Some(cv) = g.code {
                    return self.call_value(cv, args, ctx);
                }
                return Err(self.err_undef_sub(g.package, g.name));
            }
            _ => {
                if !callee.is_undef() && callee.as_ref_target(&self.heap).is_none() {
                    let raw_name = callee.to_perl_string(&self.heap, &self.interner).into_owned();
                    let strict_refs = self
                        .frames
                        .last()
                        .is_some_and(|f| (f.warnings_mask & warn_flags::STRICT_REFS) != 0);
                    if strict_refs {
                        return Err(self.err_strict_ref(&raw_name, "subroutine"));
                    }
                    if !raw_name.is_empty() {
                        let normalized = raw_name.replace('\'', "::");
                        let cur_pkg = self.current_package();
                        let (gpkg, gsym) = if let Some(pos) = normalized.rfind("::") {
                            let p = &normalized[..pos];
                            let s = &normalized[pos + 2..];
                            (
                                if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) },
                                self.interner.intern(s),
                            )
                        } else {
                            (cur_pkg, self.interner.intern(&normalized))
                        };
                        if let Some(code_val) = self.find_sub_in_pkg(gpkg, gsym) {
                            return self.call_value(code_val, args, ctx);
                        }
                    }
                }
                return Err("Not a CODE reference".to_owned());
            }
        };
        if func_id == u32::MAX {
            return Err(self.err_at("Undefined subroutine called"));
        }
        if (func_id & 0x8000_0000) != 0 {
            let idx = (func_id & 0x7FFF_FFFF) as usize;
            self.list_written = false;
            let res = match self.native_entries.get(idx).cloned() {
                Some(SubEntry::Native(f)) => self.invoke_native_sub(f, &args, ctx),
                Some(SubEntry::Constant(v)) => {
                    self.heap.retain(v);
                    Ok(v)
                }
                Some(SubEntry::ConstantList(vals)) => {
                    if ctx == Context::List {
                        for old in self.list_buf.drain(..) {
                            self.heap.release(old);
                        }
                        for &v in &vals {
                            self.heap.retain(v);
                            self.list_buf.push(v);
                        }
                        self.list_written = true;
                    }
                    let last = vals.last().copied().unwrap_or(Value::UNDEF);
                    self.heap.retain(last);
                    Ok(last)
                }
                _ => Err("Invalid native sub".to_owned()),
            };
            for a in args {
                self.heap.release(a);
            }
            if let Ok(v) = res {
                if ctx == Context::List && !self.list_written {
                    for old in self.list_buf.drain(..) {
                        self.heap.release(old);
                    }
                    self.heap.retain(v);
                    self.list_buf.push(v);
                }
                return Ok(v);
            }
            return res;
        }
        // `push_frame` takes ownership of `upvalues` and releases them on `pop_frame`.
        for &u in &upvalues {
            self.heap.retain_id(u);
        }
        self.exec_func(func_id, args, upvalues, ctx)
    }

    #[cold]
    #[inline(never)]
    pub fn drain_destroys(&mut self) {
        if self.destroy_depth >= 64 {
            return;
        }
        if !self.tied_scalars.is_empty()
            || !self.tied_arrays.is_empty()
            || !self.tied_hashes.is_empty()
        {
            let dead_s = self.tied_scalars.drain_dead(&self.heap);
            let dead_a = self.tied_arrays.drain_dead(&self.heap);
            let dead_h = self.tied_hashes.drain_dead(&self.heap);
            for v in dead_s.into_iter().chain(dead_a).chain(dead_h) {
                self.heap.release(v);
            }
        }
        if self.heap.pending_destroys.is_empty() {
            return;
        }
        self.destroy_depth += 1;
        let saved_list = std::mem::take(&mut self.list_buf);
        let saved_lw = self.list_written;
        // Drain FIFO: `pop_scope` already pushes locals in LIFO (reverse declaration) order,
        // so FIFO draining preserves exact Perl 5 LIFO destruction order (`$b` before `$a`).
        while !self.heap.pending_destroys.is_empty() {
            let batch = std::mem::take(&mut self.heap.pending_destroys);
            for pending in batch {
                if let Some(pkg) = self.heap.blessed(pending.id) {
                    enum DestroyCallee {
                        Perl { fid: u32, code_cid: GcId },
                        Value(Value),
                    }
                    let slot = ((pkg.0.wrapping_mul(31) ^ SymId::DESTROY.0) & 15) as usize;
                    let cached_ic16 = if self.method_ic16_epoch == self.isa_epoch {
                        let (cp, cm, cfid, _, code_cid) = self.method_ic16[slot];
                        if cp == pkg && cm == SymId::DESTROY && cfid != u32::MAX {
                            Some(DestroyCallee::Perl { fid: cfid, code_cid })
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let callee = if cached_ic16.is_some() {
                        cached_ic16
                    } else {
                        let mro = self.linear_isa(pkg);
                        let direct = mro
                            .iter()
                            .find_map(|&cls| {
                                self.find_sub_in_pkg(cls, SymId::DESTROY)
                                    .filter(|cv| {
                                        !cv.as_heap().is_some_and(|cid| {
                                            matches!(self.heap.get(cid), Some(HeapObj::Closure { func_id, .. }) if *func_id == u32::MAX)
                                        })
                                    })
                                    .map(|cv| (cls, cv))
                            });
                        if let Some((owner_cls, cv)) = direct {
                            let mut fast_perl = None;
                            if let Some(cid) = cv.as_heap() {
                                if let Some(HeapObj::Closure { func_id, upvalues, .. }) = self.heap.get(cid) {
                                    if (*func_id & 0x8000_0000) == 0 {
                                        let cache_cid = if upvalues.is_empty() { GcId(0) } else { cid };
                                        let fid_c = *func_id;
                                        self.record_method_ic16(pkg, SymId::DESTROY, fid_c, owner_cls, cache_cid);
                                        fast_perl = Some(DestroyCallee::Perl {
                                            fid: fid_c,
                                            code_cid: cache_cid,
                                        });
                                    }
                                }
                            }
                            Some(fast_perl.unwrap_or(DestroyCallee::Value(cv)))
                        } else {
                            let found_al = mro.iter().find_map(|&cls| {
                                self.find_sub_in_pkg(cls, SymId::AUTOLOAD).map(|cv| (cls, cv))
                            });
                            found_al.map(|(owner_pkg, al)| {
                                let full = format!("{}::DESTROY", self.interner.resolve(pkg));
                                let sv = self.heap.alloc_str(full);
                                self.set_global_scalar(owner_pkg, SymId::AUTOLOAD, sv);
                                self.heap.release(sv);
                                DestroyCallee::Value(al)
                            })
                        }
                    };
                    if let Some(callee) = callee {
                        let obj_ref = match self.heap.get(pending.id) {
                            Some(HeapObj::Closure { .. }) | Some(HeapObj::Regex(_)) => {
                                self.heap.retain_id(pending.id);
                                Value::from_heap(pending.id)
                            }
                            _ => self.heap.alloc_ref(pending.id),
                        };
                        let mut dying_wm = self.frames.last().map(|f| f.warnings_mask).unwrap_or(warn_flags::NONE);
                        let res = match callee {
                            DestroyCallee::Perl { fid, code_cid, .. } => {
                                let upvals = if code_cid == GcId(0) {
                                    Vec::new()
                                } else if let Some(HeapObj::Closure { upvalues, .. }) = self.heap.get(code_cid) {
                                    let ptr = upvalues.as_ptr();
                                    let len = upvalues.len();
                                    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
                                    for &u in slice {
                                        self.heap.retain_id(u);
                                    }
                                    self.take_upval_vec(slice)
                                } else {
                                    Vec::new()
                                };
                                let stop = self.frames.len();
                                match self.push_frame(fid, Vec::new(), upvals, None, Context::Void, true) {
                                    Ok(()) => {
                                        self.arg_stack.push(obj_ref);
                                        if let Some(top) = self.frames.last_mut() {
                                            top.arg_len = 1;
                                        }
                                        let r = self.run_loop(stop);
                                        if r.is_err() {
                                            if let Some(top) = self.frames.last() {
                                                dying_wm = top.warnings_mask;
                                            }
                                            while self.frames.len() > stop {
                                                self.pop_frame();
                                            }
                                            while self.try_stack.last().map(|t| t.frame_depth > stop).unwrap_or(false) {
                                                self.try_stack.pop();
                                            }
                                        }
                                        r
                                    }
                                    Err(e) => {
                                        self.heap.release(obj_ref);
                                        Err(e)
                                    }
                                }
                            }
                            DestroyCallee::Value(code_val) => self.call_value(code_val, vec![obj_ref], Context::Void),
                        };
                        if let Err(e) = res {
                            let had_die_obj = self.pending_die_obj.is_some();
                            if let Some(obj) = self.pending_die_obj.take() {
                                self.heap.release(obj);
                            }
                            let misc_on = (dying_wm & warn_flags::MISC) != 0
                                || ((dying_wm & warn_flags::MISC_OFF) == 0
                                    && self
                                        .get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG)
                                        .is_truthy(&self.heap));
                            if misc_on {
                                let msg = if had_die_obj || e.ends_with('\n') {
                                    format!("\t(in cleanup) {}", e)
                                } else {
                                    format!("\t(in cleanup) {}\n", e)
                                };
                                let _ = self.emit_runtime_warning(msg);
                            }
                        }
                        if self.in_global_destruct && self.heap.rc_of(pending.id) > 1 {
                            let msg = format!(
                                "DESTROY created new reference to dead object '{}' during global destruction.\n",
                                self.interner.resolve(pkg)
                            );
                            let _ = self.write_stderr(msg.as_bytes());
                        }
                    }
                }
                self.heap.finish_destroy(pending);
            }
        }
        for v in self.list_buf.drain(..) {
            self.heap.release(v);
        }
        self.list_buf = saved_list;
        self.list_written = saved_lw;
        self.destroy_depth -= 1;
    }

    fn push_frame(
        &mut self,
        func_id: u32,
        args: Vec<Value>,
        upvalues: Vec<GcId>,
        dst_reg: Option<Reg>,
        ctx: Context,
        return_to_host: bool,
    ) -> VmResult<()> {
        if self.frames.len() >= MAX_CALL_DEPTH {
            for a in args {
                self.heap.release(a);
            }
            for u in upvalues {
                self.heap.release_id(u);
            }
            return Err("Deep recursion: call stack limit exceeded\n".to_owned());
        }
        let base_reg = self.regs.len();
        let num_regs = self.sub_at(func_id as usize).num_regs as usize;
        self.regs.resize(base_reg + num_regs.max(1), Value::UNDEF);
        let arg_base = self.arg_stack.len();
        let arg_len = args.len();
        // Takes ownership of `args` and `upvalues` directly into `arg_stack` (zero HeapObj::Array alloc!).
        self.arg_stack.extend(args);
        let sub = &self.subs[func_id as usize];
        let pkg = sub.package;
        let warnings_mask = if sub.uses_warnings {
            sub.warnings_mask
        } else {
            sub.warnings_mask & warn_flags::SPECIAL_BITS
        };
        let prev_lw = self.list_written;
        self.list_written = false;
        let expect_lvalue = std::mem::take(&mut self.next_call_lvalue);
        self.frames.push(CallFrame {
            func_id,
            ip: 0,
            base_reg,
            dst_reg,
            call_ctx: ctx,
            arg_base,
            arg_orig_base: arg_base,
            arg_len,
            args_id: None,
            upvalues,
            local_undo_mark: self.local_undo.len(),
            local_marks_len: self.local_marks.len(),
            package: pkg,
            warnings_mask,
            return_to_host,
            eval_text: None,
            method_ctx: None,
            callee_id: None,
            prev_list_written: prev_lw,
            expect_lvalue,
        });
        Ok(())
    }

    #[inline]
    pub fn push_frame_from_list_buf(
        &mut self,
        func_id: u32,
        inv_opt: Option<Value>,
        upvalues: Vec<GcId>,
        dst_reg: Option<Reg>,
        ctx: Context,
    ) -> VmResult<()> {
        let f = PUSH_FRAME_HOT.get().expect("perlrs-vm-hot push_frame hook not registered");
        f(self, func_id, inv_opt, upvalues, dst_reg, ctx)
    }

    #[inline]
    fn record_scalar_ic4(&mut self, pkg: SymId, name: SymId, cid: GcId) {
        for e in &mut self.scalar_ic4 {
            if e.0 == pkg && e.1 == name {
                e.2 = cid;
                return;
            }
        }
        let slot = self.scalar_ic4_next & 3;
        self.scalar_ic4[slot] = (pkg, name, cid);
        self.scalar_ic4_next = (slot + 1) & 3;
    }

    #[inline]
    fn record_container_ic4(&mut self, sigil: GlobalSigil, pkg: SymId, name: SymId, cid: GcId) {
        for e in &mut self.container_ic4 {
            if e.0 == sigil && e.1 == pkg && e.2 == name {
                e.3 = cid;
                return;
            }
        }
        let slot = self.container_ic4_next & 3;
        self.container_ic4[slot] = (sigil, pkg, name, cid);
        self.container_ic4_next = (slot + 1) & 3;
    }

    #[inline]
    fn record_method_ic16(&mut self, pkg: SymId, method: SymId, fid: u32, owner_pkg: SymId, code_cid: GcId) {
        if method == self.next_method_sym || method == self.maybe_next_method_sym {
            return;
        }
        if self.method_ic16_epoch != self.isa_epoch {
            self.method_ic16 = [(SymId::EMPTY, SymId::EMPTY, u32::MAX, SymId::EMPTY, GcId(0)); 16];
            self.method_ic16_epoch = self.isa_epoch;
        }
        let slot = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
        self.method_ic16[slot] = (pkg, method, fid, owner_pkg, code_cid);
    }

    #[inline]
    pub fn take_upval_vec(&mut self, src: &[GcId]) -> Vec<GcId> {
        if src.is_empty() {
            return Vec::new();
        }
        let mut v = if let Some(mut pooled) = self.upval_vec_pool.pop() {
            pooled.clear();
            pooled
        } else {
            Vec::with_capacity(src.len())
        };
        v.extend_from_slice(src);
        v
    }

    #[inline]
    pub fn recycle_upval_vec(&mut self, mut v: Vec<GcId>) {
        if v.capacity() > 0 && v.capacity() <= 8 && self.upval_vec_pool.len() < 64 {
            v.clear();
            self.upval_vec_pool.push(v);
        }
    }

    #[inline]
    pub fn pop_frame(&mut self) -> CallFrame {
        let f = POP_FRAME_HOT.get().expect("perlrs-vm-hot pop_frame hook not registered");
        f(self)
    }


    #[cold]
    #[inline(never)]
    pub fn restore_locals_to(&mut self, mark: usize) {
        while self.local_undo.len() > mark {
            match self.local_undo.pop().unwrap() {
                LocalUndo::GlobalScalar { pkg, name, old, old_pos } => {
                    self.set_global_scalar(pkg, name, old);
                    self.heap.release(old);
                    if let Some(saved) = old_pos {
                        let cid = self.ensure_global_scalar_cell(pkg, name);
                        self.pos_map.insert(PosKey::Cell(cid, self.heap.slot_gen(cid)), saved);
                    }
                }
                LocalUndo::MatchState {
                    captures,
                    prematch,
                    match_str,
                    postmatch,
                    preserve_match,
                    starts,
                    ends,
                    saved_mark_depth,
                } => {
                    self.clear_pending_match_vars();
                    self.last_captures = captures;
                    self.last_prematch = prematch;
                    self.last_match = match_str;
                    self.last_postmatch = postmatch;
                    self.match_saved_depth = saved_mark_depth;
                    if self.uses_match_vars {
                        let amp = self.heap.alloc_str(self.last_match.clone());
                        self.set_global_scalar(SymId::MAIN, SymId::AMP, amp);
                        self.heap.release(amp);
                        let pre = self.heap.alloc_str(self.last_prematch.clone());
                        self.set_global_scalar(SymId::MAIN, SymId::PREMATCH, pre);
                        self.heap.release(pre);
                        let post = self.heap.alloc_str(self.last_postmatch.clone());
                        self.set_global_scalar(SymId::MAIN, SymId::POSTMATCH, post);
                        self.heap.release(post);
                        let pre_s = self.last_prematch.clone();
                        let m_s = self.last_match.clone();
                        let post_s = self.last_postmatch.clone();
                        self.set_caret_match_vars(preserve_match, &pre_s, &m_s, &post_s);
                        if let Some(lp) = self.last_captures.last_valid_val(&mut self.heap) {
                            self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, lp);
                            self.heap.release(lp);
                        } else {
                            self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, Value::UNDEF);
                        }
                        self.set_match_offset_arrays(&starts, &ends);
                    } else {
                        self.last_preserve_match = preserve_match;
                    }
                }
                LocalUndo::InputLineNo { old_val, old_io } => {
                    self.set_global_scalar(SymId::MAIN, SymId::INPUT_LINE_NO, old_val);
                    self.last_read_io = old_io;
                    self.heap.release(old_val);
                }
                LocalUndo::GlobalGlob {
                    pkg,
                    name,
                    old_gid,
                    fresh_gid: _,
                    saved_slots,
                } => {
                    for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                    for e in &mut self.scalar_ic4 { e.0 = SymId::EMPTY; }
                    if let (Some(ogid), Some((old_io, old_scalar, old_array, old_hash, old_code))) = (old_gid, saved_slots) {
                        let cur_slots = if let Some(HeapObj::Glob(g)) = self.heap.get_mut(ogid) {
                            let cur = (g.io, g.scalar, g.array, g.hash, g.code);
                            g.io = old_io;
                            g.scalar = old_scalar;
                            g.array = old_array;
                            g.hash = old_hash;
                            g.code = old_code;
                            Some(cur)
                        } else {
                            None
                        };
                        if let Some((cio, csc, car, cha, cco)) = cur_slots {
                            if let Some(id) = cio { self.heap.release_id(id); }
                            if let Some(id) = csc { self.heap.release_id(id); }
                            if let Some(id) = car { self.heap.release_id(id); }
                            if let Some(id) = cha { self.heap.release_id(id); }
                            if let Some(cv) = cco { self.heap.release(cv); }
                        } else {
                            if let Some(id) = old_io { self.heap.release_id(id); }
                            if let Some(id) = old_scalar { self.heap.release_id(id); }
                            if let Some(id) = old_array { self.heap.release_id(id); }
                            if let Some(id) = old_hash { self.heap.release_id(id); }
                            if let Some(cv) = old_code { self.heap.release(cv); }
                        }
                    }
                    let prev = if let Some(gid) = old_gid {
                        self.stashes.insert((pkg, name), gid)
                    } else {
                        self.stashes.remove(&(pkg, name))
                    };
                    if let Some(p) = prev {
                        self.heap.release_id(p);
                    }
                    if pkg == SymId::MAIN && name == SymId::UNDERSCORE {
                        self.underscore_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::UNDERSCORE);
                    } else if pkg == SymId::MAIN && self.interner.resolve(name) == "ARGVOUT" {
                        self.selected_fh = self.get_std_io(name);
                    }
                    self.bump_pkg_gen(pkg);
                    self.isa_epoch += 1;
                }
                LocalUndo::GlobalArray { pkg, name, old_aid } => {
                    for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                    let gid = self.get_or_create_glob(pkg, name);
                    let prev = if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                        std::mem::replace(&mut g.array, old_aid)
                    } else {
                        if let Some(id) = old_aid { self.heap.release_id(id); }
                        None
                    };
                    if let Some(p) = prev {
                        self.heap.release_id(p);
                    }
                    if name == SymId::ISA {
                        self.bump_pkg_gen(pkg);
                    }
                }
                LocalUndo::GlobalHash { pkg, name, old_hid } => {
                    for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                    let gid = self.get_or_create_glob(pkg, name);
                    let prev = if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                        std::mem::replace(&mut g.hash, old_hid)
                    } else {
                        if let Some(id) = old_hid { self.heap.release_id(id); }
                        None
                    };
                    if let Some(p) = prev {
                        self.heap.release_id(p);
                    }
                    if name == SymId::EMPTY {
                        self.bump_pkg_gen(pkg);
                    }
                }
                LocalUndo::HashElem { id, key, old } => {
                    let is_sig = id == self.sig_hash_id;
                    let sig_key = if is_sig { Some(key.clone()) } else { None };
                    if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                        if let Some(ov) = old {
                            if let Some(prev) = m.insert(key, ov) {
                                self.heap.release(prev);
                            }
                        } else if let Some(prev) = m.remove(&key) {
                            self.heap.release(prev);
                        }
                    } else if let Some(ov) = old {
                        self.heap.release(ov);
                    }
                    if let Some(sk) = sig_key {
                        let _ = self.sync_sig_entry(&sk, old.unwrap_or(Value::UNDEF));
                    }
                    self.heap.release_id(id);
                }
                LocalUndo::ArrayElem { id, idx, old, orig_len } => {
                    let mut truncated = Vec::new();
                    if let Some(HeapObj::Array(arr)) = self.heap.get_mut(id) {
                        if let Some(ov) = old {
                            if idx < arr.len() {
                                let prev = arr[idx];
                                arr[idx] = ov;
                                self.heap.release(prev);
                            } else {
                                self.heap.release(ov);
                            }
                        } else if arr.len() > orig_len {
                            truncated = arr.split_off(orig_len);
                        }
                    } else if let Some(ov) = old {
                        self.heap.release(ov);
                    }
                    for tv in truncated {
                        if tv.is_heap() {
                            self.heap.release(tv);
                        }
                    }
                    if old.is_none() && !self.deleted_array_slots.is_empty() {
                        if let Some(slots) = self.deleted_array_slots.get_mut(&id) {
                            slots.retain(|&s| s < orig_len);
                            if slots.is_empty() {
                                self.deleted_array_slots.remove(&id);
                            }
                        }
                    }
                    self.heap.release_id(id);
                }
            }
        }
    }

    /// Detect if a call/eval at `ip` (right after the op) is in tail return position of `fidx`
    /// so runtime `wantarray` propagates the enclosing sub's `call_ctx`.
    pub fn effective_call_ctx(&self, fidx: usize, ip: usize, dst: Reg, ctx: Context) -> Context {
        let fid = self.frame_at(fidx).func_id as usize;
        resolve_effective_call_ctx(&self.subs[fid].ops, ip, dst, ctx, self.frames[fidx].call_ctx)
    }

    fn eval_block_ctx(&self, fidx: usize, ip: usize, dst: Reg) -> Context {
        let caller_ctx = self.frames[fidx].call_ctx;
        let fid = self.frame_at(fidx).func_id as usize;
        let ops = &self.subs[fid].ops;
        let mut cur = ip;
        let mut hops = 0usize;
        while cur < ops.len() && hops < 32 {
            hops += 1;
            match ops[cur] {
                Op::Nop
                | Op::ClearReg { .. }
                | Op::ClearRegs { .. }
                | Op::ClearRegsKeepStr { .. }
                | Op::DrainDestroys
                | Op::PopLocalMark
                | Op::PopTry
                | Op::SetPackage { .. }
                | Op::SetWarnings { .. } => {
                    cur += 1;
                }
                Op::Jump { target } => {
                    cur = target as usize;
                }
                Op::Return { src, has_val: true, .. } => {
                    if src == dst {
                        return caller_ctx;
                    }
                    break;
                }
                _ => break,
            }
        }
        Context::Scalar
    }

    pub fn unwind_eval_regs(&mut self, tf: &TryFrame) {
        if tf.frame_depth == 0 || tf.frame_depth > self.frames.len() {
            return;
        }
        let f = &self.frames[tf.frame_depth - 1];
        let fid = f.func_id as usize;
        let base = f.base_reg;
        let end = tf.catch_ip.min(self.sub_at(fid).ops.len());
        let mut regs_to_clear: Vec<Reg> = Vec::new();
        let mut i = tf.push_ip + 1;
        while i < end {
            match self.sub_at(fid).ops[i] {
                Op::PushTry { catch_target, .. } => {
                    let next = catch_target as usize;
                    if next > i {
                        i = next;
                        continue;
                    }
                }
                Op::ClearReg { reg } => {
                    if reg != tf.dst_reg {
                        if let Some(pos) = regs_to_clear.iter().position(|&x| x == reg) {
                            regs_to_clear.remove(pos);
                        }
                        regs_to_clear.push(reg);
                    }
                }
                Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                    let s = start as usize;
                    let e = s + count as usize;
                    for r in (s..e).rev() {
                        let rr = r as Reg;
                        if rr != tf.dst_reg {
                            if let Some(pos) = regs_to_clear.iter().position(|&x| x == rr) {
                                regs_to_clear.remove(pos);
                            }
                            regs_to_clear.push(rr);
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
        for r in regs_to_clear {
            let idx = base + r as usize;
            if idx < self.regs.len() {
                let old = self.regs[idx];
                self.regs[idx] = Value::UNDEF;
                if old.is_heap() {
                    self.heap.release(old);
                }
            }
        }
        if !self.heap.pending_destroys.is_empty() {
            self.drain_destroys();
        }
    }

    fn caller_tuple(&self, depth: usize) -> Option<(String, String, u32, String, bool, Context, Option<String>, Option<String>)> {
        let mut entries: Vec<(String, String, u32, String, bool, Context, Option<String>, Option<String>)> = Vec::new();
        if let Some(f0) = self.frames.first() {
            let sub0 = &self.subs[f0.func_id as usize];
            if self.interner.resolve(sub0.name) == "BEGIN" {
                let bpkg = self.interner.resolve(sub0.default_package).to_owned();
                let bfile = sub0
                    .file_ranges
                    .last()
                    .map(|(_, f)| f.clone())
                    .unwrap_or_else(|| self.interner.resolve(sub0.file).to_owned());
                let bline = sub0.lines.last().copied().unwrap_or(0);
                entries.push((
                    bpkg.clone(),
                    bfile,
                    bline,
                    format!("{}::BEGIN", bpkg),
                    false,
                    Context::Void,
                    None,
                    None,
                ));
            }
        }
        let mut ti = 0usize;
        for fi in 1..self.frames.len() {
            while ti < self.try_stack.len() && self.try_stack[ti].frame_depth == fi {
                let tf = &self.try_stack[ti];
                if tf.dst_reg == Reg::MAX {
                    ti += 1;
                    continue;
                }
                let pf = &self.frames[fi - 1];
                let psub = &self.subs[pf.func_id as usize];
                let pkg = self.interner.resolve(pf.package).to_owned();
                let mut file = self.interner.resolve(psub.file).to_owned();
                for (pc, fname) in &psub.file_ranges {
                    if (*pc as usize) <= tf.push_ip {
                        file = fname.clone();
                    } else {
                        break;
                    }
                }
                entries.push((pkg, file, tf.line, "(eval)".to_owned(), false, tf.eval_ctx, None, None));
                ti += 1;
            }
            let callee = &self.frames[fi];
            let caller = &self.frames[fi - 1];
            let caller_sub = &self.subs[caller.func_id as usize];
            let caller_ip = caller.ip.saturating_sub(1);
            let line = caller_sub.lines.get(caller_ip).copied().unwrap_or(0);
            let mut file = self.interner.resolve(caller_sub.file).to_owned();
            for (pc, fname) in &caller_sub.file_ranges {
                if (*pc as usize) <= caller_ip {
                    file = fname.clone();
                } else {
                    break;
                }
            }
            let pkg = self.interner.resolve(caller.package).to_owned();
            let callee_sub = &self.subs[callee.func_id as usize];
            let forwarded_args = caller_ip >= 2
                && matches!(caller_sub.ops.get(caller_ip - 2), Some(Op::LoadArgsArray { .. }))
                && matches!(caller_sub.ops.get(caller_ip - 1), Some(Op::ArrayToList { .. }));
            let (sub_name, has_args, eval_text, is_req) = if callee_sub.is_eval {
                (
                    "(eval)".to_owned(),
                    false,
                    callee.eval_text.clone().or_else(|| Some(String::new())),
                    Some(String::new()),
                )
            } else if callee_sub.name == SymId::EMPTY {
                (
                    format!("{}::__ANON__", self.interner.resolve(callee_sub.default_package)),
                    !forwarded_args,
                    None,
                    None,
                )
            } else {
                let sname = self.interner.resolve(callee_sub.name);
                let pkg_str = if self.anonymized_stashes.contains(&callee_sub.default_package) {
                    "__ANON__"
                } else {
                    self.interner.resolve(callee_sub.default_package)
                };
                let is_phase = matches!(sname, "BEGIN" | "END" | "INIT" | "CHECK" | "UNITCHECK" | "main" | "__ANON__");
                let is_deleted = !is_phase
                    && self.materialized_gvs.contains(&(callee_sub.default_package, callee_sub.name))
                    && self.find_sub_in_pkg(callee_sub.default_package, callee_sub.name).is_none();
                (
                    if is_deleted {
                        format!("{}::__ANON__", pkg_str)
                    } else {
                        format!("{}::{}", pkg_str, sname)
                    },
                    !forwarded_args,
                    None,
                    None,
                )
            };
            entries.push((pkg, file, line, sub_name, has_args, callee.call_ctx, eval_text, is_req));
        }
        while ti < self.try_stack.len() && self.try_stack[ti].frame_depth == self.frames.len() {
            let tf = &self.try_stack[ti];
            if tf.dst_reg == Reg::MAX {
                ti += 1;
                continue;
            }
            let pf = self.frames.last()?;
            let psub = &self.subs[pf.func_id as usize];
            let pkg = self.interner.resolve(pf.package).to_owned();
            let mut file = self.interner.resolve(psub.file).to_owned();
            for (pc, fname) in &psub.file_ranges {
                if (*pc as usize) <= tf.push_ip {
                    file = fname.clone();
                } else {
                    break;
                }
            }
            entries.push((pkg, file, tf.line, "(eval)".to_owned(), false, tf.eval_ctx, None, None));
            ti += 1;
        }
        let rev_idx = entries.len().checked_sub(1 + depth)?;
        Some(entries.swap_remove(rev_idx))
    }

    #[inline(always)]
    pub fn reg_at(&self, idx: usize) -> Value {
        self.regs[idx]
    }

    #[inline(always)]
    pub fn sub_at(&self, idx: usize) -> &CompiledSub {
        &self.subs[idx]
    }

    #[inline(always)]
    pub fn frame_at(&self, idx: usize) -> &CallFrame {
        &self.frames[idx]
    }

    #[inline]
    fn set_reg(&mut self, base: usize, r: Reg, val: Value) {
        let idx = base + r as usize;
        let old = self.regs[idx];
        self.heap.retain(val);
        self.regs[idx] = val;
        if old.is_heap() {
            self.heap.release(old);
        }
    }

    /// Set register taking ownership of a freshly-allocated `Value` (avoids redundant retain+release).
    #[inline]
    pub fn set_reg_owned(&mut self, base: usize, r: Reg, val: Value) {
        let idx = base + r as usize;
        let old = self.regs[idx];
        self.regs[idx] = val;
        if old.is_heap() {
            self.heap.release(old);
        }
    }

    #[inline]
    fn val_pos_sig(&self, v: Value) -> u64 {
        if let Some(id) = v.as_heap() {
            let slen = match self.heap.get(id) {
                Some(HeapObj::Str(s)) => s.len(),
                _ => 0,
            };
            let g = self.heap.slot_gen(id) as u64;
            ((g & 0xFFFF_FFFF) << 32) ^ (id.0 as u64) ^ ((slen as u64) << 48)
        } else {
            v.0
        }
    }

    #[inline]
    fn pos_hash_key(s: &str) -> u64 {
        use std::hash::Hasher;
        let mut h = rustc_hash::FxHasher::default();
        h.write(s.as_bytes());
        h.finish() | (1u64 << 63)
    }

    fn op_writes_reg(op: &Op, reg: Reg) -> bool {
        match *op {
            Op::LoadConst { dst, .. }
            | Op::LoadLvalueCtx { dst }
            | Op::LoadStr { dst, .. }
            | Op::LoadUndef { dst }
            | Op::Move { dst, .. }
            | Op::ShiftArg { dst }
            | Op::LoadArgElem { dst, .. }
            | Op::NewCell { dst, .. }
            | Op::LoadCell { dst, .. }
            | Op::LoadUpval { dst, .. }
            | Op::LoadGlobal { dst, .. }
            | Op::GetGlobalContainer { dst, .. }
            | Op::Deref { dst, .. }
            | Op::MakeRef { dst, .. }
            | Op::MakeElemRef { dst, .. }
            | Op::MakeLvalueSubstr { dst, .. }
            | Op::MakeLvalueVec { dst, .. }
            | Op::MakeConstRef { dst, .. }
            | Op::IndexGet { dst, .. }
            | Op::IndexExists { dst, .. }
            | Op::IndexDelete { dst, .. }
            | Op::HashGetConst { dst, .. }
            | Op::HashInc { dst, .. }
            | Op::ArrayGetImm { dst, .. }
            | Op::CallBuiltin { dst, .. }
            | Op::CallNamed { dst, .. }
            | Op::CallValue { dst, .. }
            | Op::CallMethod { dst, .. }
            | Op::CallMethodDyn { dst, .. }
            | Op::GetPos { dst, .. }
            | Op::SetPos { dst, .. }
            | Op::MakeClosure { dst, .. }
            | Op::MakeQr { dst, .. }
            | Op::MakeQrDyn { dst, .. }
            | Op::Repeat { dst, .. }
            | Op::RepeatList { dst, .. }
            | Op::Concat { dst, .. }
            | Op::ConcatBytes { dst, .. }
            | Op::ConcatConst { dst, .. }
            | Op::ConcatRange { dst, .. }
            | Op::AppendConcatRange { dst, .. }
            | Op::AppendStr { dst, .. }
            | Op::Add { dst, .. }
            | Op::AddNoWarnLhs { dst, .. }
            | Op::AddImm { dst, .. }
            | Op::Sub { dst, .. }
            | Op::Mul { dst, .. }
            | Op::Div { dst, .. }
            | Op::Mod { dst, .. }
            | Op::AddInt { dst, .. }
            | Op::SubInt { dst, .. }
            | Op::MulInt { dst, .. }
            | Op::DivInt { dst, .. }
            | Op::ModInt { dst, .. }
            | Op::NegInt { dst, .. }
            | Op::IntCmp { dst, .. }
            | Op::ModImm { dst, .. }
            | Op::Pow { dst, .. }
            | Op::Neg { dst, .. }
            | Op::BitAnd { dst, .. }
            | Op::BitOr { dst, .. }
            | Op::BitXor { dst, .. }
            | Op::BitNot { dst, .. }
            | Op::BitAndNum { dst, .. }
            | Op::BitOrNum { dst, .. }
            | Op::BitXorNum { dst, .. }
            | Op::BitNotNum { dst, .. }
            | Op::BitAndInt { dst, .. }
            | Op::BitOrInt { dst, .. }
            | Op::BitXorInt { dst, .. }
            | Op::BitNotInt { dst, .. }
            | Op::StrBitAnd { dst, .. }
            | Op::StrBitOr { dst, .. }
            | Op::StrBitXor { dst, .. }
            | Op::StrBitNot { dst, .. }
            | Op::Isa { dst, .. }
            | Op::Shl { dst, .. }
            | Op::Shr { dst, .. }
            | Op::Not { dst, .. }
            | Op::IsDefined { dst, .. }
            | Op::SubExists { dst, .. }
            | Op::IsDefinedGlob { dst, .. }
            | Op::NumEq { dst, .. }
            | Op::NumNe { dst, .. }
            | Op::NumLt { dst, .. }
            | Op::NumLe { dst, .. }
            | Op::NumGt { dst, .. }
            | Op::NumGe { dst, .. }
            | Op::NumCmp { dst, .. }
            | Op::StrEq { dst, .. }
            | Op::StrNe { dst, .. }
            | Op::StrLt { dst, .. }
            | Op::StrLe { dst, .. }
            | Op::StrGt { dst, .. }
            | Op::StrGe { dst, .. }
            | Op::StrCmp { dst, .. }
            | Op::MatchRegex { dst, .. }
            | Op::MatchRegexDyn { dst, .. }
            | Op::SubstRegex { dst, .. }
            | Op::SubstRegexDyn { dst, .. }
            | Op::Translit { dst, .. }
            | Op::NewArray { dst }
            | Op::NewHash { dst }
            | Op::NewArrayFromList { dst }
            | Op::NewArrayRefFromList { dst }
            | Op::NewHashRefFromList { dst }
            | Op::ArrayLen { dst, .. }
            | Op::ArrayLastIdx { dst, .. }
            | Op::ListLen { dst }
            | Op::ListBufGet { dst, .. }
            | Op::SliceAssign { dst, .. }
            | Op::Readline { dst, .. }
            | Op::Qx { dst, .. }
            | Op::DoFile { dst, .. } => dst == reg,
            Op::ClearReg { reg: r } | Op::Inc { reg: r } | Op::Dec { reg: r } => r == reg,
            Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                reg >= start && reg < start + count
            }
            _ => false,
        }
    }

    #[cold]
    #[inline(never)]
    fn resolve_reg_live_at(&self, fidx: usize, op_idx: usize, end_ip: usize, mut reg: Reg) -> Option<Value> {
        let fid = self.frame_at(fidx).func_id as usize;
        let base = self.frames[fidx].base_reg;
        let ops = &self.subs[fid].ops;
        let mut cur = op_idx;
        let mut limit = 24usize;
        loop {
            let clobbered = ((cur + 1)..end_ip.min(ops.len()))
                .any(|k| Self::op_writes_reg(&ops[k], reg));
            if !clobbered {
                return Some(self.reg_at(base + reg as usize));
            }
            if cur == 0 || limit == 0 {
                return None;
            }
            limit -= 1;
            let mut found = None;
            let start = cur.saturating_sub(24);
            for k in (start..cur).rev() {
                if Self::op_writes_reg(&ops[k], reg) {
                    if let Op::Move { dst, src } = ops[k] {
                        if dst == reg {
                            found = Some((k, src));
                        }
                    }
                    break;
                }
            }
            if let Some((nk, nsrc)) = found {
                cur = nk;
                reg = nsrc;
            } else {
                return None;
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn resolve_pos_key(&mut self, fidx: usize, cur_ip: usize, reg: Reg, val: Value) -> PosKey {
        if let Some(vid) = val.as_heap() {
            if let Some(HeapObj::LvalueElem { container, key, is_hash }) = self.heap.get(vid) {
                let (container, key, is_hash) = (*container, *key, *is_hash);
                if is_hash {
                    let ks = key.to_perl_string(&self.heap, &self.interner);
                    let h = Self::pos_hash_key(&ks);
                    return PosKey::Elem(container, self.heap.slot_gen(container), h);
                } else if matches!(self.heap.get(container), Some(HeapObj::ScalarCell(_))) {
                    return PosKey::Cell(container, self.heap.slot_gen(container));
                } else {
                    let mut idx = key.to_i64(&self.heap);
                    if idx < 0 {
                        if let Some(HeapObj::Array(a)) = self.heap.get(container) {
                            idx += a.len() as i64;
                        }
                    }
                    if idx >= 0 {
                        return PosKey::Elem(container, self.heap.slot_gen(container), idx as u64);
                    }
                }
            }
        }
        let fid = self.frame_at(fidx).func_id as usize;
        let base = self.frames[fidx].base_reg;
        let mut cur_reg = reg;
        let mut search_end = cur_ip.min(self.sub_at(fid).ops.len());
        for _ in 0..16 {
            if search_end == 0 {
                break;
            }
            let min_j = search_end.saturating_sub(24);
            let mut def_idx: Option<usize> = None;
            for j in (min_j..search_end).rev() {
                if Self::op_writes_reg(&self.subs[fid].ops[j], cur_reg) {
                    def_idx = Some(j);
                    break;
                }
            }
            let Some(j) = def_idx else {
                break;
            };
            let op = self.sub_at(fid).ops[j];
            match op {
                Op::LoadGlobal { dst, sigil: GlobalSigil::Scalar, pkg, name } if dst == cur_reg => {
                    let cid = self.ensure_global_scalar_cell(pkg, name);
                    return PosKey::Cell(cid, self.heap.slot_gen(cid));
                }
                Op::LoadGlobal { dst, sigil: GlobalSigil::Glob, pkg, name } if dst == cur_reg => {
                    let gid = self.get_or_create_glob(pkg, name);
                    return PosKey::Cell(gid, self.heap.slot_gen(gid));
                }
                Op::LoadCell { dst, cell } if dst == cur_reg => {
                    if let Some(cv) = self.resolve_reg_live_at(fidx, j, cur_ip, cell) {
                        if let Some(cid) = cv.as_heap() {
                            return PosKey::Cell(cid, self.heap.slot_gen(cid));
                        }
                    }
                    break;
                }
                Op::LoadUpval { dst, idx } if dst == cur_reg => {
                    if let Some(&uid) = self.frames[fidx].upvalues.get(idx as usize) {
                        return PosKey::Cell(uid, self.heap.slot_gen(uid));
                    }
                    break;
                }
                Op::Move { dst, src } if dst == cur_reg => {
                    cur_reg = src;
                    search_end = j;
                    continue;
                }
                Op::Deref { dst, src, sigil: GlobalSigil::Scalar } if dst == cur_reg => {
                    if let Some(pv) = self.resolve_reg_live_at(fidx, j, cur_ip, src) {
                        if let Some(cid) = pv.as_ref_target(&self.heap) {
                            return PosKey::Cell(cid, self.heap.slot_gen(cid));
                        }
                    }
                    break;
                }
                Op::HashGetConst { dst, target, key_idx } if dst == cur_reg => {
                    if let Some(tv) = self.resolve_reg_live_at(fidx, j, cur_ip, target) {
                        if let Some(hid) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
                            let h = Self::pos_hash_key(&self.subs[fid].const_strs[key_idx as usize]);
                            return PosKey::Elem(hid, self.heap.slot_gen(hid), h);
                        }
                    }
                    if let Some(sid) = val.as_heap() {
                        return PosKey::Cell(sid, self.heap.slot_gen(sid));
                    }
                    break;
                }
                Op::LoadCapture { dst, idx } if dst == cur_reg => {
                    return PosKey::Elem(GcId(u32::MAX), self.pos_map.capture_gen, idx as u64);
                }
                Op::LoadArgElem { dst, idx } if dst == cur_reg => {
                    let raw_arg = if let Some(aid) = self.frames[fidx].args_id {
                        match self.heap.get(aid) {
                            Some(HeapObj::Array(a)) => a.get(idx as usize).copied(),
                            _ => None,
                        }
                    } else {
                        let ab = self.frames[fidx].arg_base;
                        let al = self.frames[fidx].arg_len;
                        if (idx as usize) < al {
                            self.arg_stack.get(ab + idx as usize).copied()
                        } else {
                            None
                        }
                    };
                    if let Some(rv) = raw_arg {
                        if let Some(pkey) = self.pos_key_from_raw_arg(rv) {
                            return pkey;
                        }
                    }
                    break;
                }
                Op::ArrayGetImm { dst, target, idx } if dst == cur_reg => {
                    if let Some(tv) = self.resolve_reg_live_at(fidx, j, cur_ip, target) {
                        if let Some(aid) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
                            let elem_opt = match self.heap.get(aid) {
                                Some(HeapObj::Array(a)) => a.get(idx as usize).copied(),
                                _ => None,
                            };
                            if let Some(ev) = elem_opt {
                                if let Some(pkey) = self.pos_key_from_raw_arg(ev) {
                                    return pkey;
                                }
                            }
                            return PosKey::Elem(aid, self.heap.slot_gen(aid), idx as u64);
                        }
                    }
                    if let Some(sid) = val.as_heap() {
                        return PosKey::Cell(sid, self.heap.slot_gen(sid));
                    }
                    break;
                }
                Op::IndexGet { dst, target, key, is_hash } if dst == cur_reg => {
                    if let (Some(tv), Some(kv)) = (
                        self.resolve_reg_live_at(fidx, j, cur_ip, target),
                        self.resolve_reg_live_at(fidx, j, cur_ip, key),
                    ) {
                        if let Some(tid) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
                            if is_hash {
                                let ks = kv.to_perl_string(&self.heap, &self.interner);
                                let h = Self::pos_hash_key(&ks);
                                return PosKey::Elem(tid, self.heap.slot_gen(tid), h);
                            } else {
                                let mut idx = kv.to_i64(&self.heap);
                                if idx < 0 {
                                    if let Some(HeapObj::Array(a)) = self.heap.get(tid) {
                                        idx += a.len() as i64;
                                    }
                                }
                                if idx >= 0 {
                                    return PosKey::Elem(tid, self.heap.slot_gen(tid), idx as u64);
                                }
                            }
                        }
                    }
                    if let Some(sid) = val.as_heap() {
                        return PosKey::Cell(sid, self.heap.slot_gen(sid));
                    }
                    break;
                }
                _ => break,
            }
        }
        PosKey::Local(base + cur_reg as usize)
    }

    #[inline]
    fn invalidate_pos_elem(&mut self, tid: GcId, key_id: u64) {
        if !self.pos_map.is_empty() {
            let g = self.heap.slot_gen(tid);
            self.pos_map.remove(&PosKey::Elem(tid, g, key_id));
        }
    }

    #[inline]
    fn invalidate_pos_cell(&mut self, cid: GcId) {
        if !self.pos_map.is_empty() {
            let g = self.heap.slot_gen(cid);
            self.pos_map.remove(&PosKey::Cell(cid, g));
        }
    }

    fn read_glob_slot(&mut self, gid: GcId, slot_name: &str) -> Value {
        let g = match self.heap.get(gid) {
            Some(HeapObj::Glob(g)) => (g.package, g.name, g.scalar, g.array, g.hash, g.code, g.io),
            _ => return Value::UNDEF,
        };
        match slot_name {
            "SCALAR" => {
                let cid = if let Some(cid) = g.2 {
                    self.heap.retain_id(cid);
                    cid
                } else {
                    let cid = self.heap.alloc_cell(Value::UNDEF);
                    self.heap.retain_id(cid);
                    if let Some(HeapObj::Glob(dg)) = self.heap.get_mut(gid) {
                        dg.scalar = Some(cid);
                    }
                    cid
                };
                let rv = self.heap.alloc_ref(cid);
                self.heap.release_id(cid);
                rv
            }
            "ARRAY" => match g.3 {
                Some(aid) => self.heap.alloc_ref(aid),
                None => Value::UNDEF,
            },
            "HASH" => match g.4 {
                Some(hid) => self.heap.alloc_ref(hid),
                None => Value::UNDEF,
            },
            "CODE" => match g.5 {
                Some(cv) => {
                    self.heap.retain(cv);
                    cv
                }
                None => Value::UNDEF,
            },
            "IO" => match g.6 {
                Some(ioid) => self.heap.alloc_ref(ioid),
                None => Value::UNDEF,
            },
            "GLOB" => self.heap.alloc_ref(gid),
            "NAME" => {
                let s = self.interner.resolve(g.1).to_owned();
                self.heap.alloc_str(s)
            }
            "PACKAGE" => {
                if self.anonymized_stashes.contains(&g.0) {
                    self.heap.alloc_str_slice("__ANON__")
                } else {
                    let s = self.interner.resolve(g.0).to_owned();
                    self.heap.alloc_str(s)
                }
            }
            _ => Value::UNDEF,
        }
    }

    fn clear_glob_slots(&mut self, gid: GcId) {
        for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
        for e in &mut self.scalar_ic4 { e.0 = SymId::EMPTY; }
        let (pkg, name, old_io, old_sc, old_ar, old_ha, old_co) =
            if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                (
                    g.package,
                    g.name,
                    g.io.take(),
                    g.scalar.take(),
                    g.array.take(),
                    g.hash.take(),
                    g.code.take(),
                )
            } else {
                return;
            };
        if let Some(id) = old_io { self.heap.release_id(id); }
        if let Some(id) = old_sc { self.heap.release_id(id); }
        if let Some(id) = old_ar { self.heap.release_id(id); }
        if let Some(id) = old_ha { self.heap.release_id(id); }
        if let Some(cv) = old_co { self.heap.release(cv); }
        if pkg == SymId::MAIN && name == SymId::UNDERSCORE {
            self.underscore_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::UNDERSCORE);
        }
        let name_str = self.interner.resolve(name).to_owned();
        if name == SymId::EMPTY || name_str.ends_with("::") {
            let target_pkg_str = if name == SymId::EMPTY {
                self.interner.resolve(pkg).to_owned()
            } else if pkg == SymId::MAIN {
                name_str.trim_end_matches("::").to_owned()
            } else {
                format!("{}::{}", self.interner.resolve(pkg), name_str.trim_end_matches("::"))
            };
            let target_pkg = self.interner.intern(&target_pkg_str);
            let pkg_prefix = format!("{}::", target_pkg_str);
            self.detach_stash_alias(&target_pkg_str);
            let keys: Vec<(SymId, SymId)> = self
                .stashes
                .keys()
                .copied()
                .filter(|&(p, _)| p == target_pkg || self.interner.resolve(p).starts_with(&pkg_prefix))
                .collect();
            for k in keys {
                if let Some(sgid) = self.stashes.remove(&k) {
                    self.heap.release_id(sgid);
                }
            }
            let dkeys: Vec<(SymId, SymId)> = self
                .detached_globs
                .keys()
                .copied()
                .filter(|&(p, _)| p == target_pkg || self.interner.resolve(p).starts_with(&pkg_prefix))
                .collect();
            for k in dkeys {
                if let Some(dg) = self.detached_globs.remove(&k) {
                    self.heap.release_id(dg);
                }
            }
            self.pkg_gens.insert(target_pkg, 1);
        } else {
            if let Some(dg) = self.detached_globs.remove(&(pkg, name)) {
                self.heap.release_id(dg);
            }
            self.bump_pkg_gen(pkg);
        }
        self.isa_epoch += 1;
    }

    #[cold]
    #[inline(never)]
    fn assign_glob_to_id(&mut self, dst_gid: GcId, v: Value) {
        if v.is_undef() {
            self.clear_glob_slots(dst_gid);
            return;
        }
        if v.is_small_str() || matches!(v.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_))) {
            let (pkg, name) = match self.heap.get(dst_gid) {
                Some(HeapObj::Glob(g)) => (g.package, g.name),
                _ => return,
            };
            self.assign_glob_value(pkg, name, v);
            return;
        }
        let Some(target) = v.as_heap() else { return };
        if let Some((dpkg, dname)) = match self.heap.get(dst_gid) {
            Some(HeapObj::Glob(g)) => Some((g.package, g.name)),
            _ => None,
        } {
            let dname_str = self.interner.resolve(dname);
            if dname == SymId::EMPTY || dname_str.ends_with("::") {
                if matches!(
                    self.heap.get(target),
                    Some(HeapObj::Glob(_) | HeapObj::Ref(_) | HeapObj::WeakRef(_, _))
                ) {
                    self.assign_glob_value(dpkg, dname, v);
                    return;
                }
            }
        }
        for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
        for e in &mut self.scalar_ic4 { e.0 = SymId::EMPTY; }
        self.isa_epoch += 1;
        match self.heap.get(target) {
            Some(HeapObj::Closure { .. }) => {
                self.heap.retain(v);
                let mut is_dtor = false;
                let old = if let Some(HeapObj::Glob(dg)) = self.heap.get_mut(dst_gid) {
                    is_dtor = dg.name == SymId::DESTROY || dg.name == SymId::AUTOLOAD;
                    dg.code.replace(v)
                } else {
                    None
                };
                if is_dtor {
                    self.heap.has_any_destroy = true;
                }
                if let Some(o) = old { self.heap.release(o); }
            }
            Some(HeapObj::Glob(src_g)) => {
                let (src_pkg, src_name, io, sc, ar, ha, co) = (
                    src_g.package,
                    src_g.name,
                    src_g.io,
                    src_g.scalar,
                    src_g.array,
                    src_g.hash,
                    src_g.code,
                );
                let dst_info = match self.heap.get(dst_gid) {
                    Some(HeapObj::Glob(dg)) => Some((dg.package, dg.name)),
                    _ => None,
                };
                if let Some((dst_pkg, dst_name)) = dst_info {
                    if dst_name == SymId::EMPTY && src_name == SymId::EMPTY {
                        let old_keys: Vec<(SymId, SymId)> = self
                            .stashes
                            .keys()
                            .copied()
                            .filter(|&(p, _)| p == dst_pkg)
                            .collect();
                        for k in old_keys {
                            if let Some(sgid) = self.stashes.remove(&k) {
                                self.heap.release_id(sgid);
                            }
                        }
                        let src_entries: Vec<(SymId, GcId)> = self
                            .stashes
                            .iter()
                            .filter(|&(&(p, _), _)| p == src_pkg)
                            .map(|(&(_, n), &sgid)| (n, sgid))
                            .collect();
                        for (n, sgid) in src_entries {
                            self.heap.retain_id(sgid);
                            self.stashes.insert((dst_pkg, n), sgid);
                        }
                        self.bump_pkg_gen(dst_pkg);
                        return;
                    }
                }
                if let Some(id) = io { self.heap.retain_id(id); }
                if let Some(id) = sc { self.heap.retain_id(id); }
                if let Some(id) = ar { self.heap.retain_id(id); }
                if let Some(id) = ha { self.heap.retain_id(id); }
                if let Some(cv) = co { self.heap.retain(cv); }
                let old = if let Some(HeapObj::Glob(dg)) = self.heap.get_mut(dst_gid) {
                    let old = (dg.io, dg.scalar, dg.array, dg.hash, dg.code);
                    if io.is_some() { dg.io = io; }
                    if sc.is_some() { dg.scalar = sc; }
                    if ar.is_some() { dg.array = ar; }
                    if ha.is_some() { dg.hash = ha; }
                    if co.is_some() { dg.code = co; }
                    old
                } else {
                    (None, None, None, None, None)
                };
                if io.is_some() { if let Some(id) = old.0 { self.heap.release_id(id); } }
                if sc.is_some() { if let Some(id) = old.1 { self.heap.release_id(id); } }
                if ar.is_some() { if let Some(id) = old.2 { self.heap.release_id(id); } }
                if ha.is_some() { if let Some(id) = old.3 { self.heap.release_id(id); } }
                if co.is_some() { if let Some(cv) = old.4 { self.heap.release(cv); } }
                if let Some((dst_pkg, _)) = dst_info {
                    self.bump_pkg_gen(dst_pkg);
                }
            }
            Some(HeapObj::Io(_)) => {
                self.heap.retain_id(target);
                let old = if let Some(HeapObj::Glob(dg)) = self.heap.get_mut(dst_gid) {
                    dg.io.replace(target)
                } else {
                    None
                };
                if let Some(o) = old { self.heap.release_id(o); }
            }
            Some(HeapObj::Ref(tid)) | Some(HeapObj::WeakRef(tid, _)) => {
                let tid = *tid;
                let is_special_scalar = matches!(
                    self.heap.get(tid),
                    Some(HeapObj::LvalueSubstr { .. } | HeapObj::LvalueElem { .. } | HeapObj::Glob(_))
                );
                let slot_kind = match self.heap.get(tid) {
                    Some(HeapObj::ScalarCell(_)) => 1u8,
                    Some(HeapObj::LvalueSubstr { .. } | HeapObj::LvalueElem { .. } | HeapObj::Glob(_)) => 1u8,
                    Some(HeapObj::Array(_)) => 2u8,
                    Some(HeapObj::Hash(_)) => 3u8,
                    Some(HeapObj::Closure { .. }) => 4u8,
                    Some(HeapObj::Io(_)) => 5u8,
                    _ => 0u8,
                };
                if is_special_scalar {
                    self.has_lvalue_substr = true;
                }
                if slot_kind == 4 {
                    let cv = Value::from_heap(tid);
                    self.heap.retain(cv);
                    let mut is_dtor = false;
                    let old = if let Some(HeapObj::Glob(dg)) = self.heap.get_mut(dst_gid) {
                        is_dtor = dg.name == SymId::DESTROY || dg.name == SymId::AUTOLOAD;
                        dg.code.replace(cv)
                    } else {
                        None
                    };
                    if is_dtor {
                        self.heap.has_any_destroy = true;
                    }
                    if let Some(o) = old { self.heap.release(o); }
                } else if slot_kind != 0 {
                    self.heap.retain_id(tid);
                    let old_id = if let Some(HeapObj::Glob(dg)) = self.heap.get_mut(dst_gid) {
                        match slot_kind {
                            1 => dg.scalar.replace(tid),
                            2 => dg.array.replace(tid),
                            3 => dg.hash.replace(tid),
                            5 => dg.io.replace(tid),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    if let Some(oid) = old_id { self.heap.release_id(oid); }
                }
            }
            _ => {}
        }
    }

    fn promote_local_glob_to_slot_save(&mut self, pkg: SymId, name: SymId) {
        let cur_gid = self.stashes.get(&(pkg, name)).copied();
        let Some(cur_gid) = cur_gid else { return };
        for entry in self.local_undo.iter_mut().rev() {
            if let LocalUndo::GlobalGlob {
                pkg: p,
                name: n,
                old_gid: Some(ogid),
                fresh_gid,
                saved_slots,
            } = entry
            {
                if *p == pkg && *n == name && *fresh_gid == cur_gid && saved_slots.is_none() {
                    let og = *ogid;
                    let slots = match self.heap.get(og) {
                        Some(HeapObj::Glob(g)) => (g.io, g.scalar, g.array, g.hash, g.code),
                        _ => return,
                    };
                    if let Some(id) = slots.0 { self.heap.retain_id(id); }
                    if let Some(id) = slots.1 { self.heap.retain_id(id); }
                    if let Some(id) = slots.2 { self.heap.retain_id(id); }
                    if let Some(id) = slots.3 { self.heap.retain_id(id); }
                    if let Some(cv) = slots.4 { self.heap.retain(cv); }
                    *saved_slots = Some(slots);
                    self.heap.retain_id(og);
                    if let Some(old_f) = self.stashes.insert((pkg, name), og) {
                        self.heap.release_id(old_f);
                    }
                    return;
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn assign_glob_value(&mut self, pkg: SymId, name: SymId, v: Value) {
        if v.is_undef() {
            if let Some(&gid) = self.stashes.get(&(pkg, name)) {
                self.clear_glob_slots(gid);
            } else {
                let ns = self.interner.resolve(name);
                if name == SymId::EMPTY || ns.ends_with("::") {
                    let gid = self.get_or_create_glob(pkg, name);
                    self.clear_glob_slots(gid);
                }
            }
            return;
        }
        // Symbolic typeglob alias `*Bar = "Foo"` (including stash aliases `*Left:: = "Right::"`)
        if v.is_small_str() || matches!(v.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_))) {
            let name_s = v.to_perl_string(&self.heap, &self.interner).into_owned();
            let dst_name_str = self.interner.resolve(name).to_owned();
            let is_dst_stash = name == SymId::EMPTY || dst_name_str.ends_with("::");
            if is_dst_stash {
                let dst_pkg_full = if name == SymId::EMPTY {
                    self.interner.resolve(pkg).to_owned()
                } else if pkg == SymId::MAIN {
                    dst_name_str.trim_end_matches("::").to_owned()
                } else {
                    format!("{}::{}", self.interner.resolve(pkg), dst_name_str.trim_end_matches("::"))
                };
                if name_s.ends_with("::") {
                    let src_pkg_full = name_s.trim_end_matches("::").to_owned();
                    self.alias_stash_pkg(&dst_pkg_full, &src_pkg_full);
                } else {
                    self.detach_stash_alias(&dst_pkg_full);
                    let dst_pkg_sym = self.interner.intern(&dst_pkg_full);
                    let dst_prefix = format!("{}::", dst_pkg_full);
                    self.stash_hashes.retain(|_, &mut (p, _)| {
                        p != dst_pkg_sym && !self.interner.resolve(p).starts_with(&dst_prefix)
                    });
                    let to_rm: Vec<(SymId, SymId)> = self
                        .stashes
                        .keys()
                        .copied()
                        .filter(|&(p, k)| {
                            (p == dst_pkg_sym && k != SymId::EMPTY)
                                || self.interner.resolve(p).starts_with(&dst_prefix)
                        })
                        .collect();
                    for k in to_rm {
                        if let Some(og) = self.stashes.remove(&k) {
                            self.heap.release_id(og);
                        }
                    }
                }
            }
            let (tpkg, tsym) = if let Some(pos) = name_s.rfind("::") {
                let p = &name_s[..pos];
                let s = &name_s[pos + 2..];
                let psym = if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) };
                (psym, self.interner.intern(s))
            } else {
                (pkg, self.interner.intern(&name_s))
            };
            let src_gid = self.get_or_create_glob(tpkg, tsym);
            for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
            for e in &mut self.scalar_ic4 { e.0 = SymId::EMPTY; }
            self.heap.retain_id(src_gid);
            if let Some(old_gid) = self.stashes.insert((pkg, name), src_gid) {
                self.heap.release_id(old_gid);
            }
            self.isa_epoch += 1;
        } else if let Some(target) = v.as_heap() {
            match self.heap.get(target) {
                Some(HeapObj::Closure { func_id, .. }) => {
                    let fid = *func_id;
                    let new_is_const = self.subs.get(fid as usize).is_some_and(|s| s.is_const_sub);
                    if self.const_subs.contains(&(pkg, name)) {
                        let wmask = self.caller_warnings_mask(0);
                        if (wmask & warn_flags::REDEFINE) != 0 && (wmask & warn_flags::REDEFINE_OFF) == 0 {
                            let msg = format!(
                                "Constant subroutine {}::{} redefined at {} line {}.\n",
                                self.interner.resolve(pkg),
                                self.interner.resolve(name),
                                self.current_file(),
                                self.current_line()
                            );
                            let _ = self.emit_runtime_warning(msg);
                        }
                    }
                    if new_is_const {
                        self.const_subs.insert((pkg, name));
                    } else {
                        self.const_subs.remove(&(pkg, name));
                    }
                    self.promote_local_glob_to_slot_save(pkg, name);
                    self.set_sub_val(pkg, name, v);
                }
                Some(HeapObj::Glob(src_g)) => {
                    for e in &mut self.container_ic4 {
                        e.1 = SymId::EMPTY;
                    }
                    for e in &mut self.scalar_ic4 {
                        e.0 = SymId::EMPTY;
                    }
                    let src_ar = src_g.array;
                    let src_pkg = src_g.package;
                    let src_name = src_g.name;
                    self.heap.retain_id(target);
                    if let Some(old_gid) = self.stashes.insert((pkg, name), target) {
                        self.heap.release_id(old_gid);
                    }
                    let dst_name_str = self.interner.resolve(name).to_owned();
                    let is_dst_stash = name == SymId::EMPTY || dst_name_str.ends_with("::");
                    if is_dst_stash {
                        let dst_pkg_full = if name == SymId::EMPTY {
                            self.interner.resolve(pkg).to_owned()
                        } else if pkg == SymId::MAIN {
                            dst_name_str.trim_end_matches("::").to_owned()
                        } else {
                            format!("{}::{}", self.interner.resolve(pkg), dst_name_str.trim_end_matches("::"))
                        };
                        let src_name_str = self.interner.resolve(src_name).to_owned();
                        let src_pkg_full = if src_name == SymId::EMPTY {
                            self.interner.resolve(src_pkg).to_owned()
                        } else if src_name_str.ends_with("::") {
                            if src_pkg == SymId::MAIN {
                                src_name_str.trim_end_matches("::").to_owned()
                            } else {
                                format!("{}::{}", self.interner.resolve(src_pkg), src_name_str.trim_end_matches("::"))
                            }
                        } else {
                            self.interner.resolve(src_pkg).to_owned()
                        };
                        if let Some(saved_entries) = self.detached_stashes.get(&target).cloned() {
                            let dst_norm = dst_pkg_full.trim_end_matches("::");
                            let dst_pkg_sym = self.interner.intern(dst_norm);
                            let dst_prefix = format!("{}::", dst_norm);
                            self.detach_stash_alias(dst_norm);
                            let to_rm: Vec<(SymId, SymId)> = self
                                .stashes
                                .keys()
                                .copied()
                                .filter(|&(p, k)| {
                                    (p == dst_pkg_sym && k != SymId::EMPTY)
                                        || self.interner.resolve(p).starts_with(&dst_prefix)
                                })
                                .collect();
                            for k in to_rm {
                                if let Some(og) = self.stashes.remove(&k) {
                                    self.heap.release_id(og);
                                }
                            }
                            for (rel_sub, k, g) in saved_entries {
                                let dp = if rel_sub.is_empty() {
                                    dst_pkg_sym
                                } else {
                                    self.interner.intern(&format!("{}::{}", dst_norm, rel_sub))
                                };
                                self.heap.retain_id(g);
                                if let Some(prev) = self.stashes.insert((dp, k), g) {
                                    self.heap.release_id(prev);
                                }
                            }
                            self.bump_isa_epoch();
                        } else {
                            self.alias_stash_pkg(&dst_pkg_full, &src_pkg_full);
                        }
                    }
                    if name == SymId::ISA {
                        if let Some(aid) = src_ar {
                            self.isa_array_ids.insert(aid);
                            self.isa_array_mask |= 1u64 << (aid.0 & 63);
                            let pkgs = self.isa_array_pkgs.entry(aid).or_default();
                            if !pkgs.contains(&pkg) {
                                pkgs.push(pkg);
                            }
                        }
                    }
                    self.bump_pkg_gen(pkg);
                }
                Some(HeapObj::Io(_)) => {
                    self.set_glob_io(pkg, name, target);
                }
                Some(HeapObj::Ref(tid)) | Some(HeapObj::WeakRef(tid, _)) => {
                    let tid = *tid;
                    if let Some(HeapObj::Glob(src_g)) = self.heap.get(tid) {
                        if src_g.name == SymId::EMPTY {
                            if let Some(io_id) = src_g.io {
                                self.promote_local_glob_to_slot_save(pkg, name);
                                self.set_glob_io(pkg, name, io_id);
                                return;
                            }
                        }
                    }
                    let is_special_scalar = matches!(
                        self.heap.get(tid),
                        Some(HeapObj::LvalueSubstr { .. } | HeapObj::LvalueElem { .. } | HeapObj::Glob(_))
                    );
                    let slot_kind = match self.heap.get(tid) {
                        Some(HeapObj::ScalarCell(_) | HeapObj::LvalueSubstr { .. } | HeapObj::LvalueElem { .. } | HeapObj::Glob(_)) => 1u8,
                        Some(HeapObj::Array(_)) => 2u8,
                        Some(HeapObj::Hash(_)) => 3u8,
                        Some(HeapObj::Closure { .. }) => 4u8,
                        Some(HeapObj::Io(_)) => 5u8,
                        _ => 0u8,
                    };
                    if is_special_scalar {
                        self.has_lvalue_substr = true;
                    }
                    if slot_kind != 0 {
                        self.promote_local_glob_to_slot_save(pkg, name);
                        for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                        for e in &mut self.scalar_ic4 { e.0 = SymId::EMPTY; }
                        if slot_kind == 4 {
                            self.set_sub_val(pkg, name, Value::from_heap(tid));
                        } else if slot_kind == 5 {
                            self.set_glob_io(pkg, name, tid);
                        } else {
                            let dst_gid = self.get_or_create_glob(pkg, name);
                            self.heap.retain_id(tid);
                            let old_id = if let Some(HeapObj::Glob(dg)) = self.heap.get_mut(dst_gid) {
                                match slot_kind {
                                    1 => dg.scalar.replace(tid),
                                    2 => dg.array.replace(tid),
                                    3 => dg.hash.replace(tid),
                                    _ => None,
                                }
                            } else {
                                None
                            };
                            if let Some(oid) = old_id {
                                self.heap.release_id(oid);
                            }
                            if slot_kind == 3 {
                                let dst_name_str = self.interner.resolve(name).to_owned();
                                if name == SymId::EMPTY || dst_name_str.ends_with("::") {
                                    if let Some(src_pkg) = self.stash_hash_pkg(tid) {
                                        let dst_pkg_full = if name == SymId::EMPTY {
                                            self.interner.resolve(pkg).to_owned()
                                        } else if pkg == SymId::MAIN {
                                            dst_name_str.trim_end_matches("::").to_owned()
                                        } else {
                                            format!("{}::{}", self.interner.resolve(pkg), dst_name_str.trim_end_matches("::"))
                                        };
                                        let src_pkg_full = self.interner.resolve(src_pkg).to_owned();
                                        self.alias_stash_pkg(&dst_pkg_full, &src_pkg_full);
                                    }
                                }
                            }
                            if slot_kind == 1 && pkg == SymId::MAIN && name == SymId::UNDERSCORE {
                                self.underscore_cell = tid;
                            }
                            if slot_kind == 2 && name == SymId::ISA {
                                self.isa_array_ids.insert(tid);
                                self.isa_array_mask |= 1u64 << (tid.0 & 63);
                                let pkgs = self.isa_array_pkgs.entry(tid).or_default();
                                if !pkgs.contains(&pkg) {
                                    pkgs.push(pkg);
                                }
                                self.bump_pkg_gen(pkg);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn write_stash_hash_entry(&mut self, stash_pkg: SymId, key: &str, vv: Value) {
        for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
        for e in &mut self.scalar_ic4 { e.0 = SymId::EMPTY; }
        self.isa_epoch += 1;
        if let Some(sub_pkg_name) = key.strip_suffix("::") {
            let child_pkg = if stash_pkg == SymId::MAIN {
                self.interner.intern(sub_pkg_name)
            } else {
                self.interner.intern(&format!("{}::{}", self.interner.resolve(stash_pkg), sub_pkg_name))
            };
            if let Some(hid) = vv.as_ref_target(&self.heap).or_else(|| vv.as_heap()) {
                if matches!(self.heap.get(hid), Some(HeapObj::Hash(_))) {
                    let gen = self.heap.slot_gen(hid);
                    self.stash_hashes.insert(hid, (child_pkg, gen));
                }
            }
            return;
        }
        let sym = self.interner.intern(key);
        if vv.is_undef() {
            if let Some(&gid) = self.stashes.get(&(stash_pkg, sym)) {
                let old = if let Some(HeapObj::Glob(dg)) = self.heap.get_mut(gid) {
                    (
                        dg.io.take(),
                        dg.scalar.take(),
                        dg.array.take(),
                        dg.hash.take(),
                        dg.code.take(),
                    )
                } else {
                    (None, None, None, None, None)
                };
                if let Some(x) = old.0 { self.heap.release_id(x); }
                if let Some(x) = old.1 { self.heap.release_id(x); }
                if let Some(x) = old.2 { self.heap.release_id(x); }
                if let Some(x) = old.3 { self.heap.release_id(x); }
                if let Some(x) = old.4 { self.heap.release(x); }
                self.bump_isa_epoch();
            }
            return;
        }
        if let Some(id) = vv.as_heap() {
            let mut slot_kind = 0u8;
            let mut target_id = id;
            match self.heap.get(id) {
                Some(HeapObj::Closure { .. }) => {
                    self.set_sub_val(stash_pkg, sym, vv);
                    return;
                }
                Some(HeapObj::Glob(sg)) => {
                    let sg_copy = (sg.io, sg.scalar, sg.array, sg.hash, sg.code);
                    let dst_gid = self.get_or_create_glob(stash_pkg, sym);
                    if let Some(x) = sg_copy.0 { self.heap.retain_id(x); }
                    if let Some(x) = sg_copy.1 { self.heap.retain_id(x); }
                    if let Some(x) = sg_copy.2 { self.heap.retain_id(x); }
                    if let Some(x) = sg_copy.3 { self.heap.retain_id(x); }
                    if let Some(x) = sg_copy.4 { self.heap.retain(x); }
                    let old = if let Some(HeapObj::Glob(dg)) = self.heap.get_mut(dst_gid) {
                        let old = (dg.io, dg.scalar, dg.array, dg.hash, dg.code);
                        if sg_copy.0.is_some() { dg.io = sg_copy.0; }
                        if sg_copy.1.is_some() { dg.scalar = sg_copy.1; }
                        if sg_copy.2.is_some() { dg.array = sg_copy.2; }
                        if sg_copy.3.is_some() { dg.hash = sg_copy.3; }
                        if sg_copy.4.is_some() { dg.code = sg_copy.4; }
                        old
                    } else {
                        (None, None, None, None, None)
                    };
                    if sg_copy.0.is_some() { if let Some(x) = old.0 { self.heap.release_id(x); } }
                    if sg_copy.1.is_some() { if let Some(x) = old.1 { self.heap.release_id(x); } }
                    if sg_copy.2.is_some() { if let Some(x) = old.2 { self.heap.release_id(x); } }
                    if sg_copy.3.is_some() { if let Some(x) = old.3 { self.heap.release_id(x); } }
                    if sg_copy.4.is_some() { if let Some(x) = old.4 { self.heap.release(x); } }
                    return;
                }
                Some(HeapObj::Ref(tid)) | Some(HeapObj::WeakRef(tid, _)) => {
                    target_id = *tid;
                    slot_kind = match self.heap.get(target_id) {
                        Some(HeapObj::ScalarCell(_)) => 1,
                        Some(HeapObj::Array(_)) => 2,
                        Some(HeapObj::Hash(_)) => 3,
                        Some(HeapObj::Closure { .. }) => 4,
                        Some(HeapObj::Io(_)) => 5,
                        _ => 0,
                    };
                }
                _ => {}
            }
            if slot_kind == 4 {
                self.set_sub_val(stash_pkg, sym, Value::from_heap(target_id));
            } else if slot_kind == 5 {
                self.set_glob_io(stash_pkg, sym, target_id);
            } else if slot_kind != 0 {
                let dst_gid = self.get_or_create_glob(stash_pkg, sym);
                self.heap.retain_id(target_id);
                let old_id = if let Some(HeapObj::Glob(dg)) = self.heap.get_mut(dst_gid) {
                    match slot_kind {
                        1 => dg.scalar.replace(target_id),
                        2 => dg.array.replace(target_id),
                        3 => dg.hash.replace(target_id),
                        _ => None,
                    }
                } else {
                    None
                };
                if let Some(oid) = old_id {
                    self.heap.release_id(oid);
                }
            }
        }
    }

    fn exec_method_func(
        &mut self,
        func_id: u32,
        args: Vec<Value>,
        upvalues: Vec<GcId>,
        ctx: Context,
        method_ctx: Option<(SymId, SymId, SymId)>,
    ) -> VmResult<Value> {
        let target_depth = self.frames.len();
        let prev_list_written = self.list_written;
        self.list_written = false;
        self.push_frame(func_id, args, upvalues, None, ctx, true)?;
        if let Some(top) = self.frames.last_mut() {
            top.method_ctx = method_ctx;
        }
        let result = self.run_loop(target_depth);
        self.list_written = prev_list_written;
        match result {
            Ok(val) => Ok(val),
            Err(err) => {
                while self.frames.len() > target_depth {
                    self.pop_frame();
                }
                while self.try_stack.last().map(|t| t.frame_depth > target_depth).unwrap_or(false) {
                    self.try_stack.pop();
                }
                Err(err)
            }
        }
    }

    // =========================================================================
    // Main Bytecode Dispatch Loop
    // =========================================================================

    pub fn exec_func(
        &mut self,
        func_id: u32,
        args: Vec<Value>,
        upvalues: Vec<GcId>,
        ctx: Context,
    ) -> VmResult<Value> {
        let target_depth = self.frames.len();
        let prev_list_written = self.list_written;
        self.list_written = false;
        self.push_frame(func_id, args, upvalues, None, ctx, true)?;
        let result = self.run_loop(target_depth);
        self.list_written = prev_list_written;
        match result {
            Ok(val) => Ok(val),
            Err(err) => {
                // Unwind any remaining frames belonging to this invocation
                while self.frames.len() > target_depth {
                    self.pop_frame();
                }
                while self.try_stack.last().map(|t| t.frame_depth > target_depth).unwrap_or(false) {
                    self.try_stack.pop();
                }
                Err(err)
            }
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    fn run_loop(&mut self, stop_depth: usize) -> VmResult<Value> {
        if self.host_reentrancy_depth >= MAX_HOST_REENTRANCY_DEPTH {
            return Err("Deep recursion: call stack limit exceeded\n".to_string());
        }
        self.host_reentrancy_depth += 1;
        let f = RUN_LOOP_HOT.get().expect("perlrs-vm-hot run_loop hook not registered");
        let res = f(self, stop_depth);
        self.host_reentrancy_depth -= 1;
        res
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn exec_slow_op(
        &mut self,
        op: Op,
        fidx: usize,
        fid: usize,
        ip: usize,
        base: usize,
        last_ret: &mut Value,
        host_return: &mut bool,
    ) -> VmResult<()> {
        match op {
            Op::Nop => {}
            Op::LoadConst { dst, idx } => {
                let v = self.sub_at(fid).const_vals[idx as usize];
                let v = if v.as_heap().is_some_and(|id| matches!(self.heap.get(id), Some(HeapObj::LvalueElem { .. }))) {
                    let dv = self.deref_lvalue_elem(v);
                    self.heap.retain(dv);
                    self.heap.release(v);
                    dv
                } else {
                    v
                };
                self.set_reg_owned(base, dst, v);
            }
            Op::LoadStr { dst, idx } => {
                let v = self.subs[fid].const_str_vals[idx as usize];
                self.set_reg(base, dst, v);
            }
            Op::LoadUndef { dst } => {
                self.set_reg_owned(base, dst, Value::UNDEF);
            }
            Op::Move { dst, src } => {
                let v = self.reg_at(base + src as usize);
                self.set_reg(base, dst, v);
            }
            Op::ShiftArg { dst } => {
                let aid_opt = self.frame_at(fidx).args_id;
                let v = if let Some(aid) = aid_opt {
                    if let Some(HeapObj::Array(arr)) = self.heap.get_mut(aid) {
                        if !arr.is_empty() { arr.remove(0) } else { Value::UNDEF }
                    } else {
                        Value::UNDEF
                    }
                } else {
                    let f = &mut self.frames[fidx];
                    if f.arg_len > 0 {
                        let val = self.arg_stack[f.arg_base];
                        if val.is_heap() {
                            self.heap.retain(val);
                        }
                        f.arg_base += 1;
                        f.arg_len -= 1;
                        val
                    } else {
                        Value::UNDEF
                    }
                };
                let preserve_lv = matches!(
                    self.subs[fid].ops.get(ip),
                    Some(Op::MakeRef { src, .. } | Op::MakeScalarRef { src, .. }) if *src == dst
                );
                let v = if preserve_lv {
                    v
                } else {
                    self.deref_lvalue_consume(v)?
                };
                self.set_reg_owned(base, dst, v);
            }
            Op::ClearReg { reg } => {
                let idx = base + reg as usize;
                if !self.pos_map.is_empty() {
                    self.pos_map.remove(&PosKey::Local(idx));
                }
                let old = self.regs[idx];
                self.regs[idx] = Value::UNDEF;
                if old.is_heap() {
                    if !self.tied_arrays.is_empty() || !self.tied_hashes.is_empty() {
                        if let Some(cid) = old.as_heap() {
                            if self.tied_arrays.contains_live(cid, &self.heap)
                                || self.tied_hashes.contains_live(cid, &self.heap)
                            {
                                self.clear_stale_tied_temp_regs(idx + 1, cid);
                            }
                        }
                    }
                    self.heap.release(old);
                    if !self.heap.pending_destroys.is_empty()
                        || !self.tied_arrays.is_empty()
                        || !self.tied_hashes.is_empty()
                        || !self.tied_scalars.is_empty()
                    {
                        self.drain_destroys();
                    }
                }
            }
            Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                let s = base + start as usize;
                let e = s + count as usize;
                let check_tied = !self.tied_arrays.is_empty() || !self.tied_hashes.is_empty();
                for idx in (s..e).rev() {
                    if !self.pos_map.is_empty() {
                        self.pos_map.remove(&PosKey::Local(idx));
                    }
                    let old = self.regs[idx];
                    self.regs[idx] = Value::UNDEF;
                    if old.is_heap() {
                        if check_tied {
                            if let Some(cid) = old.as_heap() {
                                if self.tied_arrays.contains_live(cid, &self.heap)
                                    || self.tied_hashes.contains_live(cid, &self.heap)
                                {
                                    self.clear_stale_tied_temp_regs(e, cid);
                                }
                            }
                        }
                        self.heap.release(old);
                    }
                }
                self.drain_destroys();
                self.heap.maybe_collect_cycles();
                if !self.heap.pending_destroys.is_empty() {
                    self.drain_destroys();
                }
            }
            Op::DrainDestroys => {
                self.drain_destroys();
                self.heap.maybe_collect_cycles();
                if !self.heap.pending_destroys.is_empty() {
                    self.drain_destroys();
                }
            }
            Op::NewCell { dst, init } => {
                let iv = self.reg_at(base + init as usize);
                if iv.as_heap().is_some_and(|id| {
                    matches!(
                        self.heap.get(id),
                        Some(HeapObj::LvalueSubstr { .. } | HeapObj::LvalueElem { .. })
                    )
                }) {
                    self.set_reg(base, dst, iv);
                } else {
                    let cid = self.heap.alloc_cell(iv);
                    self.set_reg_owned(base, dst, Value::from_heap(cid));
                }
            }
            Op::LoadCell { dst, cell } => {
                let cv = self.reg_at(base + cell as usize);
                let val = if let Some(cid) = cv.as_heap() {
                    if matches!(self.heap.get(cid), Some(HeapObj::LvalueElem { .. })) {
                        let v = self.deref_lvalue_elem(cv);
                        if v.is_heap() { self.heap.retain(v); }
                        v
                    } else if let Some(HeapObj::LvalueSubstr { target, offset, len, is_vec }) = self.heap.get(cid) {
                        let (t, o, l, iv) = (*target, *offset, *len, *is_vec);
                        self.read_lvalue_substr(t, o, l, iv)?
                    } else if !self.tied_scalars.is_empty() {
                        self.read_cell_maybe_tied(cid)?
                    } else {
                        let mut v = self.heap.cell_get(cid);
                        if let Some(vid) = v.as_heap() {
                            if let Some(HeapObj::WeakRef(tid, gen)) = self.heap.get(vid) {
                                if !self.heap.is_alive_gen(*tid, *gen) {
                                    v = Value::UNDEF;
                                    self.heap.cell_set(cid, Value::UNDEF);
                                }
                            }
                            if v.is_heap() {
                                self.heap.retain(v);
                            }
                        }
                        v
                    }
                } else {
                    Value::UNDEF
                };
                self.set_reg_owned(base, dst, val);
            }
            Op::StoreCell { cell, src } => {
                let cv = self.reg_at(base + cell as usize);
                let sv = self.reg_at(base + src as usize);
                if let Some(cid) = cv.as_heap() {
                    if matches!(self.heap.get(cid), Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })) {
                        self.write_lvalue_target(cv, sv)?;
                    } else {
                        self.invalidate_pos_cell(cid);
                        if !self.tied_scalars.is_empty()
                            || !self.readonly_ids.is_empty()
                            || Some(cid) == self.sv_undef_cell
                            || Some(cid) == self.sv_yes_cell
                            || Some(cid) == self.sv_no_cell
                        {
                            self.write_cell_maybe_tied(cid, sv)?;
                        } else {
                            self.heap.cell_set(cid, sv);
                            if !self.heap.pending_destroys.is_empty() {
                                self.drain_destroys();
                            }
                        }
                    }
                }
            }
            Op::LoadUpval { dst, idx } => {
                let uid_opt = self.frames[fidx].upvalues.get(idx as usize).copied();
                let val = if let Some(uid) = uid_opt {
                    if matches!(self.heap.get(uid), Some(HeapObj::ScalarCell(_))) {
                        if !self.tied_scalars.is_empty() {
                            self.read_cell_maybe_tied(uid)?
                        } else {
                            let v = self.heap.cell_get(uid);
                            self.heap.retain(v);
                            v
                        }
                    } else {
                        let v = Value::from_heap(uid);
                        self.heap.retain(v);
                        v
                    }
                } else {
                    Value::UNDEF
                };
                self.set_reg_owned(base, dst, val);
            }
            Op::StoreUpval { idx, src } => {
                if let Some(&uid) = self.frames[fidx].upvalues.get(idx as usize) {
                    self.invalidate_pos_cell(uid);
                    let sv = self.reg_at(base + src as usize);
                    if !self.tied_scalars.is_empty() {
                        self.write_cell_maybe_tied(uid, sv)?;
                    } else {
                        self.heap.cell_set(uid, sv);
                    }
                }
            }
            Op::GetUpvalContainer { dst, idx } => {
                if let Some(&uid) = self.frames[fidx].upvalues.get(idx as usize) {
                    self.set_reg(base, dst, Value::from_heap(uid));
                } else {
                    self.set_reg_owned(base, dst, Value::UNDEF);
                }
            }
            Op::LoadGlobal { dst, sigil, pkg, name } => {
                let is_caret_match_var = pkg == SymId::MAIN
                    && matches!(
                        self.interner.resolve(name),
                        "^PREMATCH" | "^MATCH" | "^POSTMATCH"
                    );
                if self.pending_match_vars.is_some()
                    && pkg == SymId::MAIN
                    && (is_caret_match_var
                        || matches!(
                            name,
                            SymId::UNDERSCORE
                                | SymId::AMP
                                | SymId::PREMATCH
                                | SymId::POSTMATCH
                                | SymId::MINUS
                                | SymId::PLUS
                        ))
                {
                    self.flush_pending_match_vars();
                }
                if sigil == GlobalSigil::Scalar {
                    if pkg == SymId::MAIN {
                        match self.interner.resolve(name) {
                            "^F" if !self.stashes.contains_key(&(SymId::MAIN, name)) => {
                                self.set_global_scalar(SymId::MAIN, name, Value::from_i48_unchecked(2));
                            }
                            "^T" if !self.stashes.contains_key(&(SymId::MAIN, name)) => {
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs() as i64;
                                self.set_global_scalar(SymId::MAIN, name, Value::from_i48_unchecked(now));
                            }
                            "^S" => {
                                let sv = self.compute_caret_s();
                                self.set_reg_owned(base, dst, sv);
                                return Ok(());
                            }
                            "^TAINT" => {
                                self.set_reg_owned(base, dst, Value::from_i48_unchecked(self.taint_mode as i64));
                                return Ok(());
                            }
                            "^LAST_FH" => {
                                let v = self.resolve_last_fh_value();
                                self.set_reg_owned(base, dst, v);
                                return Ok(());
                            }
                            _ => {}
                        }
                    }
                    let cid = self.ensure_global_scalar_cell(pkg, name);
                    if !self.tied_scalars.is_empty() || self.has_lvalue_substr {
                        let v = self.read_cell_maybe_tied(cid)?;
                        self.set_reg_owned(base, dst, v);
                    } else {
                        if !(is_caret_match_var
                            || (pkg == SymId::MAIN
                                && matches!(
                                    name,
                                    SymId::UNDERSCORE
                                        | SymId::AMP
                                        | SymId::PREMATCH
                                        | SymId::POSTMATCH
                                        | SymId::AUTOFLUSH
                                )))
                        {
                            self.record_scalar_ic4(pkg, name, cid);
                        }
                        let v = self.heap.cell_get(cid);
                        self.set_reg(base, dst, v);
                    }
                } else {
                    let v = match sigil {
                        GlobalSigil::Array => Value::from_heap(self.get_global_array(pkg, name)),
                        GlobalSigil::Hash => Value::from_heap(self.get_global_hash(pkg, name)),
                        GlobalSigil::Code => {
                            if let Some(cv) = self.find_sub_in_pkg(pkg, name) {
                                cv
                            } else {
                                self.ensure_builtin_pkg_loaded(pkg);
                                self.find_sub_in_pkg(pkg, name).unwrap_or(Value::UNDEF)
                            }
                        }
                        GlobalSigil::Glob => {
                            if pkg == SymId::MAIN && name == SymId::OS_ERR {
                                let _ = self.get_global_hash(SymId::MAIN, SymId::OS_ERR);
                            }
                            Value::from_heap(self.get_or_create_glob(pkg, name))
                        }
                        GlobalSigil::Scalar => unreachable!(),
                    };
                    self.set_reg(base, dst, v);
                }
            }
            Op::StoreGlobal { sigil, pkg, name, src } => {
                self.exec_store_global_op(base, sigil, pkg, name, src)?;
            }
            Op::GetGlobalContainer { dst, sigil, pkg, name } => {
                let id = match sigil {
                    GlobalSigil::Scalar => self.ensure_global_scalar_cell(pkg, name),
                    GlobalSigil::Array => {
                        let aid = self.get_global_array(pkg, name);
                        if !(pkg == SymId::MAIN && matches!(name, SymId::MINUS | SymId::PLUS)) {
                            self.record_container_ic4(sigil, pkg, name, aid);
                        }
                        aid
                    }
                    GlobalSigil::Hash => {
                        let hid = self.get_global_hash(pkg, name);
                        self.record_container_ic4(sigil, pkg, name, hid);
                        hid
                    }
                    GlobalSigil::Code => {
                        self.ensure_builtin_pkg_loaded(pkg);
                        let gid = self.get_or_create_glob(pkg, name);
                        let existing_cv = match self.heap.get(gid) {
                            Some(HeapObj::Glob(g)) => g.code,
                            _ => None,
                        };
                        if let Some(cv) = existing_cv {
                            cv.as_heap().unwrap_or(gid)
                        } else if let Some(&dgid) = self.detached_globs.get(&(pkg, name)) {
                            let dcv = match self.heap.get(dgid) {
                                Some(HeapObj::Glob(g)) => g.code,
                                _ => None,
                            };
                            if let Some(cv) = dcv {
                                cv.as_heap().unwrap_or(gid)
                            } else {
                                gid
                            }
                        } else {
                            let stub = self.heap.alloc(HeapObj::Closure {
                                func_id: u32::MAX,
                                upvalues: Vec::new(),
                                package: self.frame_at(fidx).package,
                            });
                            if let Some(HeapObj::Glob(gm)) = self.heap.get_mut(gid) {
                                gm.code = Some(Value::from_heap(stub));
                            }
                            self.bump_pkg_gen(pkg);
                            self.isa_epoch += 1;
                            stub
                        }
                    }
                    _ => {
                        if pkg == SymId::MAIN && name == SymId::OS_ERR {
                            let _ = self.get_global_hash(SymId::MAIN, SymId::OS_ERR);
                        }
                        self.get_or_create_glob(pkg, name)
                    }
                };
                self.set_reg(base, dst, Value::from_heap(id));
            }
            Op::SaveLocalGlobal { sigil, pkg, name } => {
                match sigil {
                    GlobalSigil::Scalar => {
                        let old = self.get_global_scalar(pkg, name);
                        self.heap.retain(old);
                        if pkg == SymId::MAIN && name == SymId::INPUT_LINE_NO {
                            self.local_undo.push(LocalUndo::InputLineNo {
                                old_val: old,
                                old_io: self.last_read_io,
                            });
                        } else {
                            let old_pos = if !self.pos_map.is_empty() {
                                let cid = self.ensure_global_scalar_cell(pkg, name);
                                self.pos_map.get_copied(&PosKey::Cell(cid, self.heap.slot_gen(cid)))
                            } else {
                                None
                            };
                            self.local_undo.push(LocalUndo::GlobalScalar { pkg, name, old, old_pos });
                        }
                    }
                    GlobalSigil::Glob => {
                        for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                        for e in &mut self.scalar_ic4 { e.0 = SymId::EMPTY; }
                        let fresh_gid = self.heap.alloc(HeapObj::Glob(GlobObj {
                            package: pkg,
                            name,
                            ..Default::default()
                        }));
                        let old_gid = self.stashes.insert((pkg, name), fresh_gid);
                        if pkg == SymId::MAIN && name == SymId::UNDERSCORE {
                            self.underscore_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::UNDERSCORE);
                        }
                        self.local_undo.push(LocalUndo::GlobalGlob {
                            pkg,
                            name,
                            old_gid,
                            fresh_gid,
                            saved_slots: None,
                        });
                        self.bump_pkg_gen(pkg);
                        self.isa_epoch += 1;
                    }
                    GlobalSigil::Array => {
                        for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                        let gid = self.get_or_create_glob(pkg, name);
                        let new_aid = self.heap.alloc(HeapObj::Array(Vec::new()));
                        let old_aid = if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                            g.array.replace(new_aid)
                        } else {
                            self.heap.release_id(new_aid);
                            None
                        };
                        if name == SymId::ISA {
                            self.isa_array_ids.insert(new_aid);
                            self.isa_array_mask |= 1u64 << (new_aid.0 & 63);
                            let pkgs = self.isa_array_pkgs.entry(new_aid).or_default();
                            if !pkgs.contains(&pkg) {
                                pkgs.push(pkg);
                            }
                            self.bump_pkg_gen(pkg);
                        }
                        self.local_undo.push(LocalUndo::GlobalArray { pkg, name, old_aid });
                    }
                    GlobalSigil::Hash => {
                        for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                        let gid = self.get_or_create_glob(pkg, name);
                        let new_hid = self.heap.alloc(HeapObj::Hash(PerlHash::new()));
                        let old_hid = if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                            g.hash.replace(new_hid)
                        } else {
                            self.heap.release_id(new_hid);
                            None
                        };
                        self.local_undo.push(LocalUndo::GlobalHash { pkg, name, old_hid });
                    }
                    GlobalSigil::Code => {}
                }
            }
            Op::SaveLocalElem { target, key, is_hash } => {
                self.exec_save_local_elem_op(base, target, key, is_hash)?;
            }
            Op::LoadArgsArray { dst } => {
                let aid = self.current_args_array();
                self.set_reg(base, dst, Value::from_heap(aid));
            }
            Op::LoadArgElem { dst, idx } => {
                let f = &self.frames[fidx];
                let raw_v = if let Some(aid) = f.args_id {
                    if let Some(HeapObj::Array(arr)) = self.heap.get(aid) {
                        arr.get(idx as usize).copied().unwrap_or(Value::UNDEF)
                    } else {
                        Value::UNDEF
                    }
                } else {
                    let u = idx as usize;
                    if u < f.arg_len {
                        self.arg_stack[f.arg_base + u]
                    } else {
                        Value::UNDEF
                    }
                };
                let v = self.deref_lvalue_owned(raw_v)?;
                self.set_reg_owned(base, dst, v);
            }
            Op::LoadPackage { dst } => {
                let p = self.interner.resolve(self.frame_at(fidx).package).to_owned();
                let v = self.heap.alloc_str(p);
                let v = if v.as_heap().is_some_and(|id| matches!(self.heap.get(id), Some(HeapObj::LvalueElem { .. }))) {
                    let dv = self.deref_lvalue_elem(v);
                    self.heap.retain(dv);
                    self.heap.release(v);
                    dv
                } else {
                    v
                };
                self.set_reg_owned(base, dst, v);
            }
            Op::LoadCurrentSub { dst } => {
                let mut target_fidx = fidx;
                loop {
                    let fid = self.frame_at(target_fidx).func_id;
                    let sn = self.interner.resolve(self.sub_at(fid as usize).name);
                    if (sn == "__sort__" || sn == "__eval__" || sn == "__grep__" || sn == "__map__")
                        && target_fidx > 0
                    {
                        target_fidx -= 1;
                        continue;
                    }
                    break;
                }
                let cur_fid = self.frame_at(target_fidx).func_id;
                let sname_sym = self.sub_at(cur_fid as usize).name;
                let sname = self.interner.resolve(sname_sym);
                if cur_fid == 0 || sname == "main" {
                    self.set_reg_owned(base, dst, Value::UNDEF);
                } else {
                    if let Some(cid) = self.frames[target_fidx].callee_id {
                        if matches!(self.heap.get(cid), Some(HeapObj::Closure { func_id, .. }) if *func_id == cur_fid) {
                            self.set_reg(base, dst, Value::from_heap(cid));
                            return Ok(());
                        }
                    }
                    let pkg = self.sub_at(cur_fid as usize).package;
                    let existing_named = if sname != "__anon__" && sname != "BEGIN" && sname != "UNITCHECK" {
                        self.find_sub_in_pkg(pkg, sname_sym).filter(|v| {
                            v.as_heap().is_some_and(|cid| {
                                matches!(self.heap.get(cid), Some(HeapObj::Closure { func_id, .. }) if *func_id == cur_fid)
                            })
                        })
                    } else {
                        None
                    };
                    if let Some(ev) = existing_named {
                        self.set_reg(base, dst, ev);
                    } else {
                        let upvalues = self.frames[target_fidx].upvalues.clone();
                        for &u in &upvalues {
                            self.heap.retain_id(u);
                        }
                        let cid = self.heap.alloc(HeapObj::Closure {
                            func_id: cur_fid,
                            upvalues,
                            package: self.frame_at(target_fidx).package,
                        });
                        self.set_reg_owned(base, dst, Value::from_heap(cid));
                    }
                }
            }
            Op::LoadDataHandle { dst } => {
                if let Some(io_id) = self.data_io {
                    self.set_reg(base, dst, Value::from_heap(io_id));
                } else {
                    self.set_reg_owned(base, dst, Value::UNDEF);
                }
            }
            Op::NewArray { dst } => {
                let id = self.heap.alloc(HeapObj::Array(Vec::new()));
                self.set_reg_owned(base, dst, Value::from_heap(id));
            }
            Op::ArrayExtendList { arr } => {
                let av = self.reg_at(base + arr as usize);
                if let Some(tid) = av.as_ref_target(&self.heap).or_else(|| av.as_heap()) {
                    if !self.list_buf.is_empty() && self.is_readonly(tid) {
                        for v in self.list_buf.drain(..) {
                            self.heap.release(v);
                        }
                        return Err(self.err_at("Modification of a read-only value attempted"));
                    }
                    if let Some(HeapObj::Array(a)) = self.heap.get_mut(tid) {
                        a.extend(self.list_buf.drain(..));
                    } else {
                        for v in self.list_buf.drain(..) {
                            self.heap.release(v);
                        }
                    }
                    self.on_isa_mutated(tid)?;
                } else {
                    for v in self.list_buf.drain(..) {
                        self.heap.release(v);
                    }
                }
            }
            Op::ArrayPush { arr, val } => {
                let av = self.reg_at(base + arr as usize);
                let vv = self.reg_at(base + val as usize);
                if let Some(tid) = av.as_ref_target(&self.heap).or_else(|| av.as_heap()) {
                    if self.is_readonly(tid) {
                        return Err(self.err_at("Modification of a read-only value attempted"));
                    }
                    if let Some(tie_obj) = self.tied_arrays.get_live(tid, &self.heap) {
                        let _ = crate::builtins::call_tied_method_opt(
                            self,
                            tie_obj,
                            SymId::PUSH_METHOD,
                            &[vv],
                            Context::Scalar,
                        )
                        .transpose()?;
                        if vv.is_heap() && val != arr {
                            self.regs[base + val as usize] = Value::UNDEF;
                            self.heap.release(vv);
                        }
                    } else {
                        let mut pushed = false;
                        if let Some(HeapObj::Array(a)) = self.heap.get_mut(tid) {
                            a.push(vv);
                            pushed = true;
                        }
                        if pushed {
                            if vv.is_heap() {
                                if val != arr {
                                    self.regs[base + val as usize] = Value::UNDEF;
                                } else {
                                    self.heap.retain(vv);
                                }
                            }
                            self.on_isa_mutated(tid)?;
                        }
                    }
                }
            }
            Op::NewHash { dst } => {
                let id = self.heap.alloc(HeapObj::Hash(PerlHash::new()));
                self.set_reg_owned(base, dst, Value::from_heap(id));
            }
            Op::NewArrayFromList { dst } => {
                let items = std::mem::take(&mut self.list_buf);
                let id = self.heap.alloc(HeapObj::Array(items));
                self.set_reg_owned(base, dst, Value::from_heap(id));
            }
            Op::NewArrayRefFromList { dst } => {
                let mut vec = self.heap.take_scratch_vec();
                vec.extend(self.list_buf.drain(..));
                let rv = self.heap.alloc_array_ref(vec);
                self.set_reg_owned(base, dst, rv);
            }
            Op::NewArrayRef1 { dst, val } => {
                let v = self.reg_at(base + val as usize);
                if v.is_heap() {
                    self.heap.retain(v);
                }
                let rv = self.heap.alloc_array_ref1(v);
                self.set_reg_owned(base, dst, rv);
            }
            Op::NewHashRefFromList { dst } => {
                let items = std::mem::take(&mut self.list_buf);
                let len = items.len();
                if len % 2 == 1 {
                    let fidx = self.frames.len().saturating_sub(1);
                    let warn_on = (self.frame_at(fidx).warnings_mask & warn_flags::MISC) != 0
                        || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
                    if warn_on {
                        let is_single_ref = len == 1
                            && items[0].as_ref_target(&self.heap).is_some_and(|tid| {
                                matches!(self.heap.get(tid), Some(HeapObj::Hash(_) | HeapObj::Array(_)))
                            });
                        let msg = if is_single_ref {
                            self.err_at("Reference found where even-sized list expected")
                        } else {
                            self.err_at("Odd number of elements in anonymous hash")
                        };
                        let _ = self.emit_runtime_warning(msg);
                    }
                }
                let mut map = PerlHash::new();
                let mut i = 0;
                while i < len {
                    let kv = items[i];
                    let v = if i + 1 < len { items[i + 1] } else { Value::UNDEF };
                    let old = {
                        let k = kv.to_perl_string(&self.heap, &self.interner);
                        map.insert_borrowed(&k, v)
                    };
                    if let Some(old_v) = old {
                        self.heap.release(old_v);
                    }
                    if kv.is_heap() {
                        self.heap.release(kv);
                    }
                    i += 2;
                }
                let rv = self.heap.alloc_hash_ref(map);
                self.set_reg_owned(base, dst, rv);
            }
            Op::NewHashRef1 { dst, key_idx, val } => {
                let kv = self.subs[fid].const_str_vals[key_idx as usize];
                let vv = self.reg_at(base + val as usize);
                if vv.is_heap() {
                    self.heap.retain(vv);
                }
                let mut map = PerlHash::new();
                if kv.is_small_str() {
                    map = PerlHash::Small {
                        entries: [(kv, vv), (Value::UNDEF, Value::UNDEF), (Value::UNDEF, Value::UNDEF), (Value::UNDEF, Value::UNDEF)],
                        len: 1,
                    };
                } else {
                    let k = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                    map.insert(k, vv);
                }
                let rv = self.heap.alloc_hash_ref(map);
                self.set_reg_owned(base, dst, rv);
            }
            Op::NewHashRef2 { dst, k1_idx, v1, k2_idx, v2 } => {
                let k1 = self.subs[fid].const_str_vals[k1_idx as usize];
                let k2 = self.subs[fid].const_str_vals[k2_idx as usize];
                let val1 = self.reg_at(base + v1 as usize);
                let val2 = self.reg_at(base + v2 as usize);
                let rv = if k1.is_small_str() && k2.is_small_str() {
                    if val2.is_heap() {
                        self.heap.retain(val2);
                    }
                    let map = if k1 == k2 {
                        PerlHash::Small {
                            entries: [(k1, val2), (Value::UNDEF, Value::UNDEF), (Value::UNDEF, Value::UNDEF), (Value::UNDEF, Value::UNDEF)],
                            len: 1,
                        }
                    } else {
                        if val1.is_heap() {
                            self.heap.retain(val1);
                        }
                        PerlHash::Small {
                            entries: [(k1, val1), (k2, val2), (Value::UNDEF, Value::UNDEF), (Value::UNDEF, Value::UNDEF)],
                            len: 2,
                        }
                    };
                    self.heap.alloc_hash_ref(map)
                } else {
                    if val1.is_heap() {
                        self.heap.retain(val1);
                    }
                    if val2.is_heap() {
                        self.heap.retain(val2);
                    }
                    let mut map = PerlHash::new();
                    let s1 = k1.to_perl_string(&self.heap, &self.interner).into_owned();
                    if let Some(old) = map.insert(s1, val1) {
                        self.heap.release(old);
                    }
                    let s2 = k2.to_perl_string(&self.heap, &self.interner).into_owned();
                    if let Some(old) = map.insert(s2, val2) {
                        self.heap.release(old);
                    }
                    self.heap.alloc_hash_ref(map)
                };
                self.set_reg_owned(base, dst, rv);
            }
            Op::LoopCtlNonLocal { .. } => unreachable!("handled in outer dispatch bypass"),
            Op::ModImm { dst, src, imm } => {
                let va = self.reg_at(base + src as usize);
                if let Some(ia) = va.as_inline_int() {
                    self.set_reg_owned(base, dst, Value::from_i48_unchecked(perl_mod_i64(ia, imm as i64)));
                } else {
                    let r = Value::from_i64(perl_mod_i64(va.to_i64(&self.heap), imm as i64), &mut self.heap);
                    self.set_reg_owned(base, dst, r);
                }
            }
            Op::SplitSpaceToArray { dst_arr, src_str } => {
                self.exec_split_space_to_array_op(base, dst_arr, src_str)?;
            }
            Op::SplitLitToArray { dst_arr, src_str, sep_idx } => {
                self.exec_split_lit_to_array_op(fid, base, dst_arr, src_str, sep_idx)?;
            }
            Op::MakeRef { dst, src } => {
                let v = self.reg_at(base + src as usize);
                let tid = if let Some(raw_id) = v.as_heap() {
                    match self.heap.get(raw_id) {
                        Some(HeapObj::LvalueElem { container, key, is_hash: false })
                            if key.is_undef()
                                && matches!(self.heap.get(*container), Some(HeapObj::ScalarCell(_))) =>
                        {
                            *container
                        }
                        _ => raw_id,
                    }
                } else {
                    self.heap.alloc_cell(v)
                };
                let rv = self.heap.alloc_ref(tid);
                if v.as_heap().is_none() {
                    self.heap.release_id(tid);
                }
                self.set_reg_owned(base, dst, rv);
            }
            Op::MakeElemRef { dst, target, key, is_hash } => {
                self.exec_make_elem_ref_op(base, dst, target, key, is_hash)?;
            }
            Op::MakeScalarRef { dst, src } => {
                let v = self.reg_at(base + src as usize);
                let existing_target = v.as_heap().and_then(|id| match self.heap.get(id) {
                    Some(HeapObj::LvalueElem { container, key, is_hash: false })
                        if key.is_undef()
                            && matches!(self.heap.get(*container), Some(HeapObj::ScalarCell(_))) =>
                    {
                        Some(*container)
                    }
                    Some(HeapObj::LvalueSubstr { .. } | HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. }) => Some(id),
                    _ => None,
                });
                if let Some(tid) = existing_target {
                    let rv = self.heap.alloc_ref(tid);
                    self.set_reg_owned(base, dst, rv);
                } else {
                    let eff = self.deref_lvalue_owned(v)?;
                    let cid = self.heap.alloc_cell(eff);
                    self.heap.release(eff);
                    let rv = self.heap.alloc_ref(cid);
                    self.heap.release_id(cid);
                    self.set_reg_owned(base, dst, rv);
                }
            }
            Op::Deref { dst, src, sigil } => {
                self.exec_deref_op(fidx, base, dst, src, sigil)?;
            }
            Op::ArrayLen { dst, arr } => {
                let mut v = self.reg_at(base + arr as usize);
                if let Some(ov) = self.resolve_overload_container(v, false)? {
                    let id_opt = ov.as_ref_target(&self.heap).or_else(|| ov.as_heap());
                    let len = id_opt
                        .and_then(|id| match self.heap.get(id) {
                            Some(HeapObj::Array(a)) => Some(a.len() as i64),
                            Some(HeapObj::Hash(h)) => Some(h.len() as i64),
                            _ => None,
                        })
                        .unwrap_or(0);
                    self.heap.release(ov);
                    self.set_reg_owned(base, dst, Value::from_i48_unchecked(len));
                    return Ok(());
                }
                if let Some(id) = v.as_ref_target(&self.heap).or_else(|| v.as_heap()) {
                    if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                            let rv = res?;
                            let n = rv.to_i64(&self.heap);
                            self.heap.release(rv);
                            self.set_reg_owned(base, dst, Value::from_i48_unchecked(n));
                            return Ok(());
                        }
                    }
                    let len = match self.heap.get(id) {
                        Some(HeapObj::Array(a)) => a.len() as i64,
                        Some(HeapObj::Hash(h)) => h.len() as i64,
                        _ => 0,
                    };
                    self.set_reg_owned(base, dst, Value::from_i48_unchecked(len));
                } else {
                    let _ = &mut v;
                    self.set_reg_owned(base, dst, Value::ZERO);
                }
            }
            Op::ArrayLastIdx { dst, arr } => {
                let v = self.reg_at(base + arr as usize);
                if let Some(ov) = self.resolve_overload_container(v, false)? {
                    let last = ov
                        .as_ref_target(&self.heap)
                        .or_else(|| ov.as_heap())
                        .and_then(|id| match self.heap.get(id) {
                            Some(HeapObj::Array(a)) => Some(a.len() as i64 - 1),
                            _ => None,
                        })
                        .unwrap_or(-1);
                    self.heap.release(ov);
                    self.set_reg_owned(base, dst, Value::from_i48_unchecked(last));
                    return Ok(());
                }
                let tid = v.as_ref_target(&self.heap).or_else(|| v.as_heap());
                if self.frames[fidx].expect_lvalue {
                    if let Some(id) = tid {
                        if matches!(self.heap.get(id), Some(HeapObj::Array(_)))
                            && self.array_last_idx_is_lvalue_return(fid, ip, dst)
                        {
                            self.heap.retain_id(id);
                            let key = Value::from_small_str("\x00#").unwrap();
                            let lv_id = self.heap.alloc(HeapObj::LvalueElem {
                                container: id,
                                key,
                                is_hash: false,
                            });
                            let rv = self.heap.alloc_ref(lv_id);
                            self.heap.release_id(lv_id);
                            self.has_lvalue_substr = true;
                            self.set_reg_owned(base, dst, rv);
                            return Ok(());
                        }
                    }
                }
                if let Some(id) = tid {
                    if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                            let rv = res?;
                            let n = rv.to_i64(&self.heap) - 1;
                            self.heap.release(rv);
                            self.set_reg_owned(base, dst, Value::from_i48_unchecked(n));
                            return Ok(());
                        }
                    }
                }
                let last = match tid.and_then(|id| self.heap.get(id)) {
                    Some(HeapObj::Array(a)) => a.len() as i64 - 1,
                    _ => -1,
                };
                self.set_reg_owned(base, dst, Value::from_i48_unchecked(last));
            }
            Op::ArrayToList { arr } => {
                let v = self.reg_at(base + arr as usize);
                let ov_opt = self.resolve_overload_container(v, false)?;
                let tgt = ov_opt.unwrap_or(v);
                if let Some(id) = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap()) {
                    if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                        let len = match self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                            Some(res) => {
                                let rv = res?;
                                let raw_n = rv.to_i64(&self.heap);
                                self.heap.release(rv);
                                if raw_n < 0 {
                                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                                    return Err(self.err_at("FETCHSIZE returned a negative value"));
                                }
                                raw_n as usize
                            }
                            None => 0,
                        };
                        for i in 0..len {
                            let iv = Value::from_i64(i as i64, &mut self.heap);
                            let elem = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[iv], Context::Scalar) {
                                Some(res) => res?,
                                None => Value::UNDEF,
                            };
                            self.heap.release(iv);
                            self.list_buf.push(elem);
                        }
                    } else {
                        let items: Vec<Value> = match self.heap.get(id) {
                            Some(HeapObj::Array(a)) => a.clone(),
                            Some(HeapObj::Glob(g)) => g
                                .array
                                .and_then(|aid| match self.heap.get(aid) {
                                    Some(HeapObj::Array(a)) => Some(a.clone()),
                                    _ => None,
                                })
                                .unwrap_or_default(),
                            _ => Vec::new(),
                        };
                        for x in items {
                            let dv = self.deref_lvalue_elem(x);
                            self.heap.retain(dv);
                            self.list_buf.push(dv);
                        }
                    }
                }
                if let Some(ov) = ov_opt {
                    self.heap.release(ov);
                }
            }
            Op::JoinArrayWithListSep { dst, arr } => {
                let sep = self.get_global_scalar_str(SymId::MAIN, SymId::LIST_SEP);
                let v = self.reg_at(base + arr as usize);
                let ov_opt = self.resolve_overload_container(v, false)?;
                let tgt = ov_opt.unwrap_or(v);
                let mut out = String::new();
                if let Some(id) = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap()) {
                    if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                        let len = match self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                            Some(res) => {
                                let rv = res?;
                                let raw_n = rv.to_i64(&self.heap);
                                self.heap.release(rv);
                                if raw_n < 0 {
                                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                                    return Err(self.err_at("FETCHSIZE returned a negative value"));
                                }
                                raw_n as usize
                            }
                            None => 0,
                        };
                        for i in 0..len {
                            if i > 0 {
                                out.push_str(&sep);
                            }
                            let iv = Value::from_i64(i as i64, &mut self.heap);
                            let elem = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[iv], Context::Scalar) {
                                Some(res) => res?,
                                None => Value::UNDEF,
                            };
                            self.heap.release(iv);
                            out.push_str(&elem.to_perl_string(&self.heap, &self.interner));
                            self.heap.release(elem);
                        }
                    } else if let Some(HeapObj::Array(a)) = self.heap.get(id) {
                        let has_lv = a.iter().any(|item| {
                            item.as_heap().is_some_and(|eid| {
                                matches!(
                                    self.heap.get(eid),
                                    Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
                                )
                            })
                        });
                        if has_lv {
                            let items = a.clone();
                            for (idx, item) in items.into_iter().enumerate() {
                                if idx > 0 {
                                    out.push_str(&sep);
                                }
                                let v = self.deref_lvalue_owned(item)?;
                                out.push_str(&v.to_perl_string(&self.heap, &self.interner));
                                self.heap.release(v);
                            }
                        } else {
                            for (idx, item) in a.iter().enumerate() {
                                if idx > 0 {
                                    out.push_str(&sep);
                                }
                                out.push_str(&item.to_perl_string(&self.heap, &self.interner));
                            }
                        }
                    }
                }
                if let Some(ov) = ov_opt {
                    self.heap.release(ov);
                }
                let sv = self.heap.alloc_str(out);
                self.set_reg_owned(base, dst, sv);
            }
            Op::HashToList { arr_or_hash } => {
                let v = self.reg_at(base + arr_or_hash as usize);
                let ov_opt = self.resolve_overload_container(v, true)?;
                let tgt = ov_opt.unwrap_or(v);
                if let Some(id) = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap()) {
                    if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                        let mut cur_k = match self.call_tied_container_method(tie_obj, SymId::FIRSTKEY, &[], Context::Scalar) {
                            Some(res) => res?,
                            None => Value::UNDEF,
                        };
                        while cur_k.is_defined(&self.heap) {
                            let val = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[cur_k], Context::Scalar) {
                                Some(res) => res?,
                                None => Value::UNDEF,
                            };
                            let next_k = match self.call_tied_container_method(tie_obj, SymId::NEXTKEY, &[cur_k], Context::Scalar) {
                                Some(res) => res?,
                                None => Value::UNDEF,
                            };
                            self.list_buf.push(cur_k);
                            self.list_buf.push(val);
                            cur_k = next_k;
                        }
                        self.heap.release(cur_k);
                    } else {
                        if let Some(pkg) = self.stash_hash_pkg(id) {
                            self.sync_stash_hash(pkg, id);
                        }
                        self.refresh_errno_hash_if_needed(id);
                        let pairs: Vec<(String, Value)> = match self.heap.get(id) {
                            Some(HeapObj::Hash(m)) => m.entries_vec(),
                            Some(HeapObj::Glob(g)) => {
                                if let Some(hid) = g.hash {
                                    match self.heap.get(hid) {
                                        Some(HeapObj::Hash(m)) => m.entries_vec(),
                                        _ => Vec::new(),
                                    }
                                } else {
                                    Vec::new()
                                }
                            }
                            _ => {
                                if let Some(ov) = ov_opt {
                                    self.heap.release(ov);
                                }
                                return Err(self.err_at("Not a HASH reference"));
                            }
                        };
                        for (k, val) in pairs {
                            let kv = self.heap.alloc_str(k);
                            self.list_buf.push(kv);
                            self.heap.retain(val);
                            self.list_buf.push(val);
                        }
                    }
                }
                if let Some(ov) = ov_opt {
                    self.heap.release(ov);
                }
            }
            Op::AssignListToArray { dst } => {
                self.exec_assign_list_to_array_op(base, dst)?;
            }
            Op::AssignListToHash { dst } => {
                self.exec_assign_list_to_hash_op(base, dst, false)?;
            }
            Op::UndefHash { dst } => {
                self.exec_assign_list_to_hash_op(base, dst, true)?;
            }
            Op::ListBufGet { dst, idx } => {
                let raw_v = self.list_buf.get(idx as usize).copied().unwrap_or(Value::UNDEF);
                let v = self.deref_lvalue_owned(raw_v)?;
                self.set_reg_owned(base, dst, v);
            }
            Op::ListBufTailToArray { dst, from } => {
                let f = from as usize;
                let mut tail = Vec::new();
                if f < self.list_buf.len() {
                    let slice: Vec<Value> = self.list_buf[f..].to_vec();
                    tail.reserve(slice.len());
                    for raw_v in slice {
                        tail.push(self.deref_lvalue_owned(raw_v)?);
                    }
                }
                if let Some(id) = self.reg_at(base + dst as usize).as_ref_target(&self.heap).or_else(|| self.reg_at(base + dst as usize).as_heap()) {
                    if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::CLEAR_METHOD, &[], Context::Void) {
                            let r = res?;
                            self.heap.release(r);
                        }
                        if !tail.is_empty() {
                            let extend_sym = self.interner.intern("EXTEND");
                            let len_v = Value::from_i64(tail.len() as i64, &mut self.heap);
                            if let Some(res) = self.call_tied_container_method(tie_obj, extend_sym, &[len_v], Context::Void) {
                                let r = res?;
                                self.heap.release(r);
                            }
                            self.heap.release(len_v);
                        }
                        for (i, val) in tail.into_iter().enumerate() {
                            let iv = Value::from_i64(i as i64, &mut self.heap);
                            if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[iv, val], Context::Void) {
                                let r = res?;
                                self.heap.release(r);
                            }
                            self.heap.release(iv);
                            self.heap.release(val);
                        }
                        return Ok(());
                    }
                    if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&id) {
                        self.isa_epoch += 1;
                    }
                    if !self.deleted_array_slots.is_empty() {
                        self.deleted_array_slots.remove(&id);
                    }
                    let old = if let Some(HeapObj::Array(a)) = self.heap.get_mut(id) {
                        std::mem::replace(a, tail)
                    } else {
                        tail
                    };
                    for ov in old {
                        self.heap.release(ov);
                    }
                } else {
                    for ov in tail {
                        self.heap.release(ov);
                    }
                }
            }
            Op::ListBufTailToHash { dst, from } => {
                let f = from as usize;
                if let Some(id) = self.reg_at(base + dst as usize).as_ref_target(&self.heap).or_else(|| self.reg_at(base + dst as usize).as_heap()) {
                    if !matches!(self.heap.get(id), Some(HeapObj::Hash(_))) {
                        return Err(self.err_at("Not a HASH reference"));
                    }
                    if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::CLEAR_METHOD, &[], Context::Void) {
                            let r = res?;
                            self.heap.release(r);
                        }
                        let items: Vec<Value> = if f < self.list_buf.len() { self.list_buf[f..].to_vec() } else { Vec::new() };
                        let mut i = 0usize;
                        while i < items.len() {
                            let kv = items[i];
                            let vv = items.get(i + 1).copied().unwrap_or(Value::UNDEF);
                            if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[kv, vv], Context::Void) {
                                let r = res?;
                                self.heap.release(r);
                            }
                            i += 2;
                        }
                        return Ok(());
                    }
                    let old_buckets = if f < self.list_buf.len() {
                        match self.heap.get(id) {
                            Some(HeapObj::Hash(m)) => m.bucket_stats().1,
                            _ => 0,
                        }
                    } else {
                        0
                    };
                    let mut map = if old_buckets > 8 {
                        PerlHash::with_capacity(old_buckets)
                    } else {
                        PerlHash::new()
                    };
                    let mut i = f;
                    while i < self.list_buf.len() {
                        let v = self.list_buf.get(i + 1).copied().unwrap_or(Value::UNDEF);
                        let old = {
                            let k = self.list_buf[i].to_perl_string(&self.heap, &self.interner);
                            if id == self.sig_hash_id {
                                let ks = k.into_owned();
                                self.sync_sig_entry(&ks, v)?;
                                map.insert(ks, v)
                            } else {
                                map.insert_borrowed(&k, v)
                            }
                        };
                        self.heap.retain(v);
                        if let Some(old) = old {
                            self.heap.release(old);
                        }
                        i += 2;
                    }
                    let old = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                        std::mem::replace(m, map)
                    } else {
                        map
                    };
                    for ov in old.into_values_vec() {
                        self.heap.release(ov);
                    }
                }
            }
            Op::ClearList => {
                for v in self.list_buf.drain(..) {
                    self.heap.release(v);
                }
            }
            Op::PushList { src } => {
                let v = self.reg_at(base + src as usize);
                self.heap.retain(v);
                self.list_buf.push(v);
            }
            Op::PushListFlatten { src, sigil } => {
                self.exec_push_list_flatten_op(base, src, sigil)?;
            }
            Op::PopListRaw { dst } => {
                let v = self.list_buf.pop().unwrap_or(Value::UNDEF);
                for rest in self.list_buf.drain(..) {
                    self.heap.release(rest);
                }
                self.set_reg_owned(base, dst, v);
            }
            Op::PopListTo { dst } => {
                let v = self.list_buf.pop().unwrap_or(Value::UNDEF);
                for rest in self.list_buf.drain(..) {
                    self.heap.release(rest);
                }
                let preserve_lv = matches!(
                    self.subs[fid].ops.get(ip),
                    Some(Op::MakeRef { src, .. } | Op::MakeScalarRef { src, .. }) if *src == dst
                );
                let v = if preserve_lv {
                    v
                } else {
                    self.deref_lvalue_consume(v)?
                };
                self.set_reg_owned(base, dst, v);
            }
            Op::ListLen { dst } => {
                self.set_reg_owned(base, dst, Value::from_i48_unchecked(self.list_buf.len() as i64));
            }
            Op::BuildRangeList { lhs, rhs } => {
                self.exec_build_range_list_op(fid, ip, base, lhs, rhs)?;
            }
            Op::ArrayGetImm { dst, target, idx } => {
                let mut tv = self.reg_at(base + target as usize);
                if tv.is_undef() {
                    let v = self.heap.take_scratch_vec();
                    let rv = self.heap.alloc_array_ref(v);
                    self.set_reg_owned(base, target, rv);
                    tv = rv;
                }
                let ov_opt = self.resolve_overload_container(tv, false)?;
                let tgt = ov_opt.unwrap_or(tv);
                let raw_tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
                let tid = self.resolve_sym_array_target(tgt, raw_tid)?;
                if let Some(id) = tid {
                    if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                        let iv = Value::from_i48_unchecked(idx as i64);
                        let out = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[iv], Context::Scalar) {
                            Some(res) => res?,
                            None => Value::UNDEF,
                        };
                        if let Some(ov) = ov_opt { self.heap.release(ov); }
                        self.set_reg_owned(base, dst, out);
                        return Ok(());
                    }
                }
                let raw = if let Some(id) = tid {
                    match self.heap.get(id) {
                        Some(HeapObj::Array(arr)) => arr.get(idx as usize).copied().unwrap_or(Value::UNDEF),
                        _ => Value::UNDEF,
                    }
                } else {
                    Value::UNDEF
                };
                let out = self.deref_lvalue_owned(raw)?;
                self.set_reg_owned(base, dst, out);
                if let Some(ov) = ov_opt { self.heap.release(ov); }
            }
            Op::HashGetConst { dst, target, key_idx } => {
                self.exec_hash_get_const_op(fid, base, dst, target, key_idx)?;
            }
            Op::IndexGet { dst, target, key, is_hash } => {
                let mut tv = self.reg_at(base + target as usize);
                let kv = self.reg_at(base + key as usize);
                if tv.is_undef() {
                    let rv = if is_hash {
                        self.heap.alloc_hash_ref(PerlHash::new())
                    } else {
                        let v = self.heap.take_scratch_vec();
                        self.heap.alloc_array_ref(v)
                    };
                    self.set_reg_owned(base, target, rv);
                    tv = rv;
                }
                if is_hash {
                    if let Some(id) = tv.as_heap() {
                        if matches!(self.heap.get(id), Some(HeapObj::Glob(_))) {
                            let k = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                            let rv = self.read_glob_slot(id, &k);
                            self.set_reg_owned(base, dst, rv);
                            return Ok(());
                        }
                    }
                }
                let ov_opt = self.resolve_overload_container(tv, is_hash)?;
                let tgt = ov_opt.unwrap_or(tv);
                let raw_tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
                let tid = if is_hash {
                    self.resolve_sym_hash_target(tgt, raw_tid)?
                } else {
                    self.resolve_sym_array_target(tgt, raw_tid)?
                };
                if let Some(id) = tid {
                    if is_hash {
                        if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                            let out = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[kv], Context::Scalar) {
                                Some(res) => res?,
                                None => Value::UNDEF,
                            };
                            if let Some(ov) = ov_opt { self.heap.release(ov); }
                            self.set_reg_owned(base, dst, out);
                            return Ok(());
                        }
                    } else if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                        if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&id) {
                            self.isa_epoch += 1;
                        }
                        let mut idx = kv.to_i64(&self.heap);
                        let allow_neg = idx < 0 && self.tied_array_allows_negative_indices(tie_obj);
                        if idx < 0 && !allow_neg {
                            if let Some(res) = self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                                let rv = res?;
                                let sz = rv.to_i64(&self.heap);
                                self.heap.release(rv);
                                if sz < 0 {
                                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                                    return Err(self.err_at("FETCHSIZE returned a negative value"));
                                }
                                idx += sz;
                            }
                        }
                        let out = if idx >= 0 || allow_neg {
                            let iv = Value::from_i64(idx, &mut self.heap);
                            let val = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[iv], Context::Scalar) {
                                Some(res) => res?,
                                None => Value::UNDEF,
                            };
                            self.heap.release(iv);
                            val
                        } else {
                            Value::UNDEF
                        };
                        if let Some(ov) = ov_opt { self.heap.release(ov); }
                        self.set_reg_owned(base, dst, out);
                        return Ok(());
                    }
                }
                let out = if let Some(id) = tid {
                    if is_hash {
                        if id == self.os_err_hash_id {
                            let k = kv.to_perl_string(&self.heap, &self.interner);
                            let v = self.read_errno_hash_entry(&k);
                            self.set_reg_owned(base, dst, v);
                            if let Some(ov) = ov_opt { self.heap.release(ov); }
                            return Ok(());
                        }
                        if let Some(pkg) = self.stash_hash_pkg(id) {
                            self.sync_stash_hash(pkg, id);
                        }
                        let is_main_stash = !self.const_subs.is_empty()
                            && self.get_global_hash_opt(SymId::MAIN, SymId::EMPTY) == Some(id);
                        if kv.is_small_str() {
                            let found = match self.heap.get(id) {
                                Some(HeapObj::Hash(m)) => m.get_by_val(kv, ""),
                                _ => None,
                            };
                            if let Some(v) = found {
                                v
                            } else if is_main_stash {
                                let k_owned = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                                let sym = self.interner.intern(&k_owned);
                                if self.const_subs.contains(&(SymId::MAIN, sym)) {
                                    let cid = self.heap.alloc_cell(Value::ZERO);
                                    let rv = self.heap.alloc_ref(cid);
                                    self.heap.release_id(cid);
                                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                                    self.set_reg_owned(base, dst, rv);
                                    return Ok(());
                                }
                                Value::UNDEF
                            } else {
                                Value::UNDEF
                            }
                        } else {
                            let k = kv.to_perl_string(&self.heap, &self.interner);
                            let found = match self.heap.get(id) {
                                Some(HeapObj::Hash(m)) => m.get_str(&k),
                                _ => None,
                            };
                            if let Some(v) = found {
                                v
                            } else if is_main_stash {
                                let k_owned = k.into_owned();
                                let sym = self.interner.intern(&k_owned);
                                if self.const_subs.contains(&(SymId::MAIN, sym)) {
                                    let cid = self.heap.alloc_cell(Value::ZERO);
                                    let rv = self.heap.alloc_ref(cid);
                                    self.heap.release_id(cid);
                                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                                    self.set_reg_owned(base, dst, rv);
                                    return Ok(());
                                }
                                Value::UNDEF
                            } else {
                                Value::UNDEF
                            }
                        }
                    } else {
                        if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&id) {
                            self.isa_epoch += 1;
                        }
                        let mut idx = kv.to_i64(&self.heap);
                        let raw = match self.heap.get(id) {
                            Some(HeapObj::Array(arr)) => {
                                if idx < 0 { idx += arr.len() as i64; }
                                if idx >= 0 {
                                    arr.get(idx as usize).copied().unwrap_or(Value::UNDEF)
                                } else {
                                    Value::UNDEF
                                }
                            }
                            _ => Value::UNDEF,
                        };
                        let out = self.deref_lvalue_owned(raw)?;
                        self.set_reg_owned(base, dst, out);
                        if let Some(ov) = ov_opt { self.heap.release(ov); }
                        return Ok(());
                    }
                } else {
                    Value::UNDEF
                };
                self.set_reg(base, dst, out);
                if let Some(ov) = ov_opt { self.heap.release(ov); }
            }
            Op::IndexSet { target, key, val, is_hash } => {
                self.exec_index_set_op(base, target, key, val, is_hash)?;
            }
            Op::ArraySetImm { target, idx, val } => {
                self.exec_array_set_imm_op(base, target, idx, val)?;
            }
            Op::HashSetConst { target, key_idx, val } => {
                self.exec_hash_set_const_op(base, target, key_idx, val)?;
            }
            Op::HashInc { target, key, delta, dst, is_post, want_val, magic_str } => {
                self.exec_hash_inc_op(base, target, key, delta, dst, is_post, want_val, magic_str)?;
            }
            Op::HashAddVal { target, key, rhs, dst, want_val } => {
                let mut tv = self.reg_at(base + target as usize);
                if tv.is_undef() {
                    let rv = self.heap.alloc_hash_ref(PerlHash::new());
                    self.set_reg_owned(base, target, rv);
                    tv = rv;
                }
                let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                let kv = self.reg_at(base + key as usize);
                let rv = self.reg_at(base + rhs as usize);
                let Some(id) = tid else {
                    if want_val {
                        let nv = self.num_to_value(rv.to_f64(&self.heap));
                        self.set_reg_owned(base, dst, nv);
                    }
                    return Ok(());
                };
                let key_s = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                if !self.readonly_hash_keys.is_empty()
                    && self.readonly_hash_keys.contains(&(id, self.heap.gen_of(id), key_s.clone()))
                {
                    return Err(self.err_at("Modification of a read-only value attempted"));
                }
                let old_v = match self.heap.get(id) {
                    Some(HeapObj::Hash(m)) => m.get_str(&key_s).unwrap_or(Value::UNDEF),
                    _ => Value::UNDEF,
                };
                let new_v = self.num_to_value(old_v.to_f64(&self.heap) + rv.to_f64(&self.heap));
                self.heap.retain(new_v);
                let prev = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                    m.insert(key_s, new_v)
                } else {
                    self.heap.release(new_v);
                    None
                };
                if want_val {
                    self.set_reg(base, dst, new_v);
                }
                self.heap.release(new_v);
                if let Some(ov) = prev {
                    self.heap.release(ov);
                }
            }
            Op::HashIncConcatConst { target, str_idx, src, delta, dst, is_post, want_val, magic_str, is_suffix } => {
                self.exec_hash_inc_concat_const_op(base, target, str_idx, src, delta, dst, is_post, want_val, magic_str, is_suffix);
            }
            Op::IndexExists { dst, target, key, is_hash } => {
                self.exec_index_exists_op(base, dst, target, key, is_hash)?;
            }
            Op::IndexDelete { dst, target, key, is_hash } => {
                self.exec_index_delete_op(base, dst, target, key, is_hash)?;
            }
            Op::SliceToList { target, is_hash } => {
                self.exec_slice_to_list_op(base, target, is_hash)?;
            }
            Op::KvSliceToList { target, is_hash } => {
                self.exec_kv_slice_to_list_op(base, target, is_hash)?;
            }
            Op::SliceAssign { dst, target, keys_arr, is_hash, ctx } => {
                self.exec_slice_assign_op(base, dst, target, keys_arr, is_hash, ctx)?;
            }
            Op::SliceDelete { dst, target, is_hash, is_kv, ctx } => {
                self.exec_slice_delete_op(base, dst, target, is_hash, is_kv, ctx)?;
            }
            Op::PushLocalMark => {
                self.local_marks.push(self.local_undo.len());
            }
            Op::PopLocalMark => {
                if let Some(mark) = self.local_marks.pop() {
                    if self.local_undo.len() > mark {
                        self.restore_locals_to(mark);
                    }
                }
            }
            Op::MatchAltMarker { dst_branch, mask } => {
                let branch = self.strip_alt_marker_captures(mask);
                self.set_reg_owned(base, dst_branch, Value::from_i48_unchecked(branch));
            }
            Op::MakeConstClosure { dst, val } => {
                let cv = self.reg_at(base + val as usize);
                let sub_fid = self.subs.len() as u32;
                let mut csub = crate::bytecode::CompiledSub::new(
                    sub_fid,
                    SymId::EMPTY,
                    self.frame_at(fidx).package,
                    self.sub_at(fid).file,
                );
                csub.is_const_sub = true;
                csub.proto = Some(String::new());
                csub.num_regs = 1;
                csub.emit(Op::LoadUpval { dst: 0, idx: 0 }, 0);
                csub.emit(Op::Return { src: 0, has_val: true, from_list: false }, 0);
                self.subs.push(csub);
                let cell_id = self.heap.alloc_cell(cv);
                let clo = self.heap.alloc(HeapObj::Closure {
                    func_id: sub_fid,
                    package: self.frame_at(fidx).package,
                    upvalues: vec![cell_id],
                });
                let clo_v = Value::from_heap(clo);
                self.set_reg_owned(base, dst, clo_v);
            }

            // Fast unboxed 48-bit integer arithmetic with exact i128 (full IV+UV 64-bit) promotion!
            Op::Add { dst, a, b } | Op::AddNoWarnLhs { dst, a, b } => {
                let warn_lhs = matches!(op, Op::Add { .. });
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "+") {
                        let rv = res?;
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                }
                if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                    let s = ia + ib;
                    if (INT48_MIN..=INT48_MAX).contains(&s) {
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(s));
                        return Ok(());
                    }
                }
                if (warn_lhs && va.is_undef()) || vb.is_undef() {
                    self.emit_uninit_add_warning(fidx)?;
                }
                if let (Some(ia), Some(ib)) = (va.as_exact_i128(&self.heap), vb.as_exact_i128(&self.heap)) {
                    if let Some(s) = ia.checked_add(ib) {
                        if s >= i64::MIN as i128 && s <= u64::MAX as i128 {
                            let r = Value::from_i128(s, &mut self.heap);
                            self.set_reg_owned(base, dst, r);
                            return Ok(());
                        }
                    }
                }
                let fa = if !self.overloads.is_empty() && self.is_overloaded(va) {
                    self.overload_to_f64(va)?
                } else {
                    if warn_lhs && !va.is_undef() && !va.looks_like_number(&self.heap) && va.as_ref_target(&self.heap).is_none() {
                        self.emit_non_numeric_warning(fidx, va, "addition (+)")?;
                    }
                    va.to_f64(&self.heap)
                };
                let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) {
                    self.overload_to_f64(vb)?
                } else {
                    if !vb.is_undef() && !vb.looks_like_number(&self.heap) && vb.as_ref_target(&self.heap).is_none() {
                        self.emit_non_numeric_warning(fidx, vb, "addition (+)")?;
                    }
                    vb.to_f64(&self.heap)
                };
                let r = self.num_to_value(fa + fb);
                self.set_reg_owned(base, dst, r);
            }
            Op::AddImm { dst, src, imm } => {
                let va = self.reg_at(base + src as usize);
                if !self.overloads.is_empty() && self.is_overloaded(va) {
                    let vb = Value::from_i48_unchecked(imm as i64);
                    if let Some(res) = self.call_binop_overload(va, vb, "+") {
                        let rv = res?;
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                    let fa = self.overload_to_f64(va)?;
                    let r = self.num_to_value(fa + imm as f64);
                    self.set_reg_owned(base, dst, r);
                    return Ok(());
                }
                if let Some(ia) = va.as_inline_int() {
                    let s = ia + imm as i64;
                    if (INT48_MIN..=INT48_MAX).contains(&s) {
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(s));
                        return Ok(());
                    }
                }
                if va.is_undef() {
                    self.emit_uninit_add_warning(fidx)?;
                } else if !va.looks_like_number(&self.heap) && va.as_ref_target(&self.heap).is_none() {
                    self.emit_non_numeric_warning(fidx, va, "addition (+)")?;
                }
                if let Some(ia) = va.as_exact_i128(&self.heap) {
                    if let Some(s) = ia.checked_add(imm as i128) {
                        if s >= i64::MIN as i128 && s <= u64::MAX as i128 {
                            let r = Value::from_i128(s, &mut self.heap);
                            self.set_reg_owned(base, dst, r);
                            return Ok(());
                        }
                    }
                }
                let r = self.num_to_value(va.to_f64(&self.heap) + imm as f64);
                self.set_reg_owned(base, dst, r);
            }
            Op::Sub { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "-") {
                        let rv = res?;
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                }
                if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                    let d = ia - ib;
                    if (INT48_MIN..=INT48_MAX).contains(&d) {
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(d));
                        return Ok(());
                    }
                }
                if let (Some(ia), Some(ib)) = (va.as_exact_i128(&self.heap), vb.as_exact_i128(&self.heap)) {
                    if let Some(d) = ia.checked_sub(ib) {
                        if d >= i64::MIN as i128 && d <= u64::MAX as i128 {
                            let r = Value::from_i128(d, &mut self.heap);
                            self.set_reg_owned(base, dst, r);
                            return Ok(());
                        }
                    }
                }
                let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                let r = self.num_to_value(fa - fb);
                self.set_reg_owned(base, dst, r);
            }
            Op::Mul { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "*") {
                        let rv = res?;
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                }
                if !va.is_defined(&self.heap) || !vb.is_defined(&self.heap) {
                    self.emit_uninit_op_warning(fidx, "multiplication (*)")?;
                }
                if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                    if let Some(p) = ia.checked_mul(ib) {
                        if (INT48_MIN..=INT48_MAX).contains(&p) {
                            self.set_reg_owned(base, dst, Value::from_i48_unchecked(p));
                            return Ok(());
                        }
                    }
                }
                if let (Some(ia), Some(ib)) = (va.as_exact_i128(&self.heap), vb.as_exact_i128(&self.heap)) {
                    if let Some(p) = ia.checked_mul(ib) {
                        if p >= i64::MIN as i128 && p <= u64::MAX as i128 {
                            let r = Value::from_i128(p, &mut self.heap);
                            self.set_reg_owned(base, dst, r);
                            return Ok(());
                        }
                    }
                }
                let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                let r = self.num_to_value(fa * fb);
                self.set_reg_owned(base, dst, r);
            }
            Op::Div { dst, a, b } => {
                let va_v = self.reg_at(base + a as usize);
                let vb_v = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va_v, vb_v, "/") {
                        let rv = res?;
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                }
                if !va_v.is_defined(&self.heap) || !vb_v.is_defined(&self.heap) {
                    self.emit_uninit_op_warning(fidx, "division (/)")?;
                }
                let va = if !self.overloads.is_empty() && self.is_overloaded(va_v) { self.overload_to_f64(va_v)? } else { va_v.to_f64(&self.heap) };
                let vb = if !self.overloads.is_empty() && self.is_overloaded(vb_v) { self.overload_to_f64(vb_v)? } else { vb_v.to_f64(&self.heap) };
                if vb == 0.0 {
                    return Err(self.err_at("Illegal division by zero"));
                }
                let r = self.num_to_value(va / vb);
                self.set_reg_owned(base, dst, r);
            }
            Op::Mod { dst, a, b } => {
                const I64_BOUND: f64 = 9_223_372_036_854_775_808.0; // 2^63
                let va_val = self.reg_at(base + a as usize);
                let vb_val = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va_val, vb_val, "%") {
                        let rv = res?;
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                }
                let fa = va_val.to_f64(&self.heap);
                let fb = vb_val.to_f64(&self.heap);
                if !fa.is_finite()
                    || !fb.is_finite()
                    || fa < -I64_BOUND
                    || fa >= I64_BOUND
                    || fb < -I64_BOUND
                    || fb >= I64_BOUND
                {
                    if fb == 0.0 {
                        return Err(self.err_at("Illegal modulus zero"));
                    }
                    let r = if !fa.is_finite() || !fb.is_finite() {
                        f64::NAN
                    } else {
                        let mut rem = fa % fb;
                        if rem != 0.0 && ((rem < 0.0) != (fb < 0.0)) {
                            rem += fb;
                        }
                        rem
                    };
                    let rv = self.num_to_value(r);
                    self.set_reg_owned(base, dst, rv);
                } else {
                    let va = va_val.to_i64(&self.heap);
                    let vb = vb_val.to_i64(&self.heap);
                    if vb == 0 {
                        return Err(self.err_at("Illegal modulus zero"));
                    }
                    let r = Value::from_i64(perl_mod_i64(va, vb), &mut self.heap);
                    self.set_reg_owned(base, dst, r);
                }
            }
            Op::AddInt { dst, a, b } => {
                let va = self.val_to_i64_wrapping(self.reg_at(base + a as usize));
                let vb = self.val_to_i64_wrapping(self.reg_at(base + b as usize));
                let r = Value::from_i64(va.wrapping_add(vb), &mut self.heap);
                self.set_reg_owned(base, dst, r);
            }
            Op::SubInt { dst, a, b } => {
                let va = self.val_to_i64_wrapping(self.reg_at(base + a as usize));
                let vb = self.val_to_i64_wrapping(self.reg_at(base + b as usize));
                let r = Value::from_i64(va.wrapping_sub(vb), &mut self.heap);
                self.set_reg_owned(base, dst, r);
            }
            Op::MulInt { dst, a, b } => {
                let va_v = self.reg_at(base + a as usize);
                let vb_v = self.reg_at(base + b as usize);
                if !va_v.is_defined(&self.heap) || !vb_v.is_defined(&self.heap) {
                    self.emit_uninit_op_warning(fidx, "integer multiplication (*)")?;
                }
                let va = self.val_to_i64_wrapping(va_v);
                let vb = self.val_to_i64_wrapping(vb_v);
                let r = Value::from_i64(va.wrapping_mul(vb), &mut self.heap);
                self.set_reg_owned(base, dst, r);
            }
            Op::DivInt { dst, a, b } => {
                let va_v = self.reg_at(base + a as usize);
                let vb_v = self.reg_at(base + b as usize);
                if !va_v.is_defined(&self.heap) || !vb_v.is_defined(&self.heap) {
                    self.emit_uninit_op_warning(fidx, "integer division (/)")?;
                }
                let va = self.val_to_i64_wrapping(va_v);
                let vb = self.val_to_i64_wrapping(vb_v);
                if vb == 0 {
                    return Err(self.err_at("Illegal division by zero"));
                }
                let r = Value::from_i64(va.wrapping_div(vb), &mut self.heap);
                self.set_reg_owned(base, dst, r);
            }
            Op::ModInt { dst, a, b } => {
                let va = self.val_to_i64_wrapping(self.reg_at(base + a as usize));
                let vb = self.val_to_i64_wrapping(self.reg_at(base + b as usize));
                if vb == 0 {
                    return Err(self.err_at("Illegal modulus zero"));
                }
                let r = Value::from_i64(va.wrapping_rem(vb), &mut self.heap);
                self.set_reg_owned(base, dst, r);
            }
            Op::NegInt { dst, src } => {
                self.exec_neg_int_op(base, dst, src);
            }
            Op::IntCmp { dst, a, b, kind } => {
                self.exec_int_cmp_op(base, dst, a, b, kind);
            }
            Op::Pow { dst, a, b } => {
                let va_v = self.reg_at(base + a as usize);
                let vb_v = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va_v, vb_v, "**") {
                        let rv = res?;
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                }
                if !va_v.is_defined(&self.heap) || !vb_v.is_defined(&self.heap) {
                    self.emit_uninit_op_warning(fidx, "exponentiation (**)")?;
                }
                let va = if !self.overloads.is_empty() && self.is_overloaded(va_v) { self.overload_to_f64(va_v)? } else { va_v.to_f64(&self.heap) };
                let vb = if !self.overloads.is_empty() && self.is_overloaded(vb_v) { self.overload_to_f64(vb_v)? } else { vb_v.to_f64(&self.heap) };
                let r = self.num_to_value(va.powf(vb));
                self.set_reg_owned(base, dst, r);
            }
            Op::Neg { dst, src } => {
                let v = self.reg_at(base + src as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_unary_overload(v, "neg") {
                        let rv = res?;
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                }
                if let Some(i) = v.as_inline_int() {
                    self.set_reg_owned(base, dst, Value::from_i48_unchecked(-i));
                } else if let Some(bi) = v.as_heap().and_then(|id| match self.heap.get(id) {
                    Some(HeapObj::BigInt(n)) => Some(*n),
                    _ => None,
                }) {
                    let nv = self.neg_bigint_cold(bi);
                    self.set_reg_owned(base, dst, nv);
                } else if (v.is_small_str() || matches!(v.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_))))
                    && !self.is_overloaded(v)
                {
                    let s = v.to_perl_string(&self.heap, &self.interner).into_owned();
                    let is_num = v.looks_like_number(&self.heap);
                    let neg_str = if !is_num {
                        if let Some(rest) = s.strip_prefix('+') {
                            if rest.chars().next().map(|c| c.is_ascii_alphanumeric() || c == '_').unwrap_or(false) {
                                Some(format!("-{}", rest))
                            } else {
                                None
                            }
                        } else if let Some(rest) = s.strip_prefix('-') {
                            if rest.chars().next().map(|c| c.is_ascii_alphanumeric() || c == '_').unwrap_or(false) {
                                Some(format!("+{}", rest))
                            } else {
                                None
                            }
                        } else if s.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false) {
                            Some(format!("-{}", s))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(ns) = neg_str {
                        let nv = self.heap.alloc_str(ns);
                        self.set_reg_owned(base, dst, nv);
                    } else if let Some(bi) = v.as_exact_i128(&self.heap) {
                        let nv = self.neg_bigint_cold(bi);
                        self.set_reg_owned(base, dst, nv);
                    } else {
                        let f = v.to_f64(&self.heap);
                        if !is_num && f == 0.0 {
                            self.set_reg_owned(base, dst, Value::ZERO);
                        } else {
                            self.set_reg_owned(base, dst, Value::from_f64(-f));
                        }
                    }
                } else if !self.is_overloaded(v)
                    && v.as_exact_i128(&self.heap).is_some()
                {
                    let bi = v.as_exact_i128(&self.heap).unwrap();
                    let nv = self.neg_bigint_cold(bi);
                    self.set_reg_owned(base, dst, nv);
                } else {
                    let f = if !self.overloads.is_empty() && self.is_overloaded(v) { self.overload_to_f64(v)? } else { v.to_f64(&self.heap) };
                    self.set_reg_owned(base, dst, Value::from_f64(-f));
                }
            }
            Op::Pos { dst, src } => {
                let v = self.reg_at(base + src as usize);
                self.set_reg(base, dst, v);
            }
            Op::Inc { reg } => {
                let v = self.reg_at(base + reg as usize);
                if let Some(i) = v.as_inline_int() {
                    if i < INT48_MAX {
                        self.regs[base + reg as usize] = Value::from_i48_unchecked(i + 1);
                        return Ok(());
                    }
                }
                if v.is_undef() {
                    self.regs[base + reg as usize] = Value::ONE;
                    if ip >= 2 {
                        let ops = &self.subs[fid].ops;
                        if let Some(Op::Move { dst: prev_dst, src: prev_src }) = ops.get(ip - 2) {
                            if *prev_src == reg && self.regs[base + *prev_dst as usize].is_undef() {
                                let is_postinc = matches!(
                                    ops.get(ip),
                                    Some(
                                        Op::StoreGlobal { src: s, .. }
                                            | Op::StoreCell { src: s, .. }
                                            | Op::StoreUpval { src: s, .. }
                                            | Op::IndexSet { val: s, .. }
                                            | Op::HashSetConst { val: s, .. }
                                            | Op::ArraySetImm { val: s, .. }
                                    ) if *s == reg
                                ) || (ip >= 3 && matches!(
                                    ops.get(ip - 3),
                                    Some(
                                        Op::LoadGlobal { dst: d, .. }
                                            | Op::LoadCell { dst: d, .. }
                                            | Op::LoadUpval { dst: d, .. }
                                            | Op::IndexGet { dst: d, .. }
                                            | Op::HashGetConst { dst: d, .. }
                                            | Op::ArrayGetImm { dst: d, .. }
                                    ) if *d == reg
                                ));
                                if is_postinc {
                                    self.regs[base + *prev_dst as usize] = Value::ZERO;
                                }
                            }
                        }
                    }
                    return Ok(());
                }
                if !self.overloads.is_empty() && self.is_overloaded(v) {
                    if let Some(res) = self.call_unary_overload(v, "++") {
                        let rv = res?;
                        self.set_reg_owned(base, reg, rv);
                        return Ok(());
                    }
                    if let Some(res) = self.call_binop_overload(v, Value::ONE, "+") {
                        let rv = res?;
                        self.set_reg_owned(base, reg, rv);
                        return Ok(());
                    }
                    let n = self.overload_to_f64(v)?;
                    let r = self.num_to_value(n + 1.0);
                    self.set_reg_owned(base, reg, r);
                    return Ok(());
                }
                if let Some((b, l)) = v.as_small_str() {
                    let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                    if !v.looks_like_number(&self.heap) {
                        if let Some(next_s) = perl_str_inc(s) {
                            let nv = self.heap.alloc_str(next_s);
                            self.set_reg_owned(base, reg, nv);
                            return Ok(());
                        }
                    }
                } else if let Some(id) = v.as_heap() {
                    if let Some(HeapObj::Str(s)) = self.heap.get(id) {
                        if !v.looks_like_number(&self.heap) {
                            if let Some(next_s) = perl_str_inc(s) {
                                let nv = self.heap.alloc_str(next_s);
                                self.set_reg_owned(base, reg, nv);
                                return Ok(());
                            }
                        }
                    } else if matches!(self.heap.get(id), Some(HeapObj::Glob(_))) {
                        let ops = &self.subs[fid].ops;
                        let is_global_alias = (ip >= 2
                            && matches!(ops.get(ip - 2), Some(Op::LoadGlobal { dst: d, .. }) if *d == reg))
                            || (ip >= 3
                                && matches!(ops.get(ip - 3), Some(Op::LoadGlobal { dst: d, .. }) if *d == reg));
                        if is_global_alias {
                            return Err(self.err_at("Modification of a read-only value attempted"));
                        }
                    }
                }
                if let Some(ia) = v.as_exact_i128(&self.heap) {
                    if let Some(s) = ia.checked_add(1) {
                        if s >= i64::MIN as i128 && s <= u64::MAX as i128 {
                            let r = Value::from_i128(s, &mut self.heap);
                            self.set_reg_owned(base, reg, r);
                            return Ok(());
                        }
                    }
                }
                let r = self.num_to_value(v.to_f64(&self.heap) + 1.0);
                self.set_reg_owned(base, reg, r);
            }
            Op::Dec { reg } => {
                let v = self.reg_at(base + reg as usize);
                if let Some(i) = v.as_inline_int() {
                    if i > INT48_MIN {
                        self.regs[base + reg as usize] = Value::from_i48_unchecked(i - 1);
                        return Ok(());
                    }
                }
                if !self.overloads.is_empty() && self.is_overloaded(v) {
                    if let Some(res) = self.call_unary_overload(v, "--") {
                        let rv = res?;
                        self.set_reg_owned(base, reg, rv);
                        return Ok(());
                    }
                    if let Some(res) = self.call_binop_overload(v, Value::ONE, "-") {
                        let rv = res?;
                        self.set_reg_owned(base, reg, rv);
                        return Ok(());
                    }
                    let n = self.overload_to_f64(v)?;
                    let r = self.num_to_value(n - 1.0);
                    self.set_reg_owned(base, reg, r);
                    return Ok(());
                }
                if v.as_heap().is_some_and(|id| matches!(self.heap.get(id), Some(HeapObj::Glob(_)))) {
                    let ops = &self.subs[fid].ops;
                    let is_global_alias = (ip >= 2
                        && matches!(ops.get(ip - 2), Some(Op::LoadGlobal { dst: d, .. }) if *d == reg))
                        || (ip >= 3
                            && matches!(ops.get(ip - 3), Some(Op::LoadGlobal { dst: d, .. }) if *d == reg));
                    if is_global_alias {
                        return Err(self.err_at("Modification of a read-only value attempted"));
                    }
                }
                if let Some(ia) = v.as_exact_i128(&self.heap) {
                    if let Some(s) = ia.checked_sub(1) {
                        if s >= i64::MIN as i128 && s <= u64::MAX as i128 {
                            let r = Value::from_i128(s, &mut self.heap);
                            self.set_reg_owned(base, reg, r);
                            return Ok(());
                        }
                    }
                }
                let r = self.num_to_value(v.to_f64(&self.heap) - 1.0);
                self.set_reg_owned(base, reg, r);
            }
            Op::Concat { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if let Some(res) = self.try_concat_overload(va, vb) {
                    let nv = res?;
                    self.set_reg_owned(base, dst, nv);
                    return Ok(());
                }
                if va.is_undef() || vb.is_undef() {
                    let fidx = self.frames.len() - 1;
                    self.emit_uninit_concat_warning(fidx)?;
                }
                let mut stack = [0u8; 64];
                if let Some(len_a) = write_val_fast(va, &self.heap, &mut stack) {
                    if let Some(len_b) = write_val_fast(vb, &self.heap, &mut stack[len_a..]) {
                        let total = len_a + len_b;
                        let s = unsafe { std::str::from_utf8_unchecked(&stack[..total]) };
                        let nv = self.heap.alloc_str_val(s);
                        self.set_reg_owned(base, dst, nv);
                        return Ok(());
                    }
                }
                let sa = va.to_perl_string(&self.heap, &self.interner);
                let sb = vb.to_perl_string(&self.heap, &self.interner);
                let mut out = String::with_capacity(sa.len() + sb.len());
                out.push_str(&sa);
                out.push_str(&sb);
                let nv = self.heap.alloc_str(out);
                self.set_reg_owned(base, dst, nv);
            }
            Op::HashIncConcat2 { target, a, sep_idx, b, delta, dst, is_post, want_val, magic_str } => {
                self.exec_hash_inc_concat2_op(base, target, a, sep_idx, b, delta, dst, is_post, want_val, magic_str);
            }
            Op::ConcatConst { dst, str_idx, src, is_suffix } => {
                let fid = self.frame_at(self.frames.len() - 1).func_id as usize;
                let va = self.subs[fid].const_str_vals[str_idx as usize];
                let vb = self.reg_at(base + src as usize);
                let (first_v, second_v) = if is_suffix { (vb, va) } else { (va, vb) };
                if let Some(res) = self.try_concat_overload(first_v, second_v) {
                    let nv = res?;
                    self.set_reg_owned(base, dst, nv);
                    return Ok(());
                }
                if vb.is_undef() {
                    let fidx = self.frames.len() - 1;
                    self.emit_uninit_concat_warning(fidx)?;
                }
                let mut stack = [0u8; 64];
                if let Some(len_a) = write_val_fast(first_v, &self.heap, &mut stack) {
                    if let Some(len_b) = write_val_fast(second_v, &self.heap, &mut stack[len_a..]) {
                        let s = unsafe { std::str::from_utf8_unchecked(&stack[..len_a + len_b]) };
                        let nv = self.heap.alloc_str_val(s);
                        self.set_reg_owned(base, dst, nv);
                        return Ok(());
                    }
                }
                let sa = first_v.to_perl_string(&self.heap, &self.interner);
                let sb = second_v.to_perl_string(&self.heap, &self.interner);
                let mut out = String::with_capacity(sa.len() + sb.len());
                out.push_str(&sa);
                out.push_str(&sb);
                let nv = self.heap.alloc_str(out);
                self.set_reg_owned(base, dst, nv);
            }
            Op::AppendStr { dst, src } => {
                let dst_v = self.reg_at(base + dst as usize);
                let src_v = self.reg_at(base + src as usize);
                if let Some(res) = self.try_concat_overload(dst_v, src_v) {
                    let nv = res?;
                    self.set_reg_owned(base, dst, nv);
                    return Ok(());
                }
                if src_v.is_undef() {
                    let fidx = self.frames.len() - 1;
                    self.emit_uninit_concat_warning(fidx)?;
                }
                let sb = src_v
                    .to_perl_string(&self.heap, &self.interner)
                    .into_owned();
                if let Some(id) = dst_v.as_heap() {
                    if self.heap.rc_of(id) == 1 {
                        if let Some((is_ascii, new_len)) = self.heap.append_str_in_place(id, &sb) {
                            if is_ascii {
                                self.ascii_str_cache = Some((id, self.heap.slot_gen(id), new_len));
                            } else if self.ascii_str_cache.is_some_and(|(cid, _, _)| cid == id) {
                                self.ascii_str_cache = None;
                            }
                            return Ok(());
                        }
                    }
                }
                let mut out = dst_v.to_perl_string(&self.heap, &self.interner).into_owned();
                out.push_str(&sb);
                let nv = self.heap.alloc_str(out);
                self.set_reg_owned(base, dst, nv);
            }
            Op::AppendConcatRange { dst, start, count } => {
                let s = start as usize;
                let c = count as usize;
                let dst_v = self.reg_at(base + dst as usize);
                if dst_v.is_undef() || (0..c).any(|i| self.reg_at(base + s + i).is_undef()) {
                    let fidx = self.frames.len() - 1;
                    self.emit_uninit_concat_warning(fidx)?;
                }
                if !self.overloads.is_empty()
                    && (self.is_overloaded(dst_v)
                        || (0..c).any(|i| self.is_overloaded(self.reg_at(base + s + i))))
                {
                    let mut acc = dst_v;
                    self.heap.retain(acc);
                    for i in 0..c {
                        let rhs = self.reg_at(base + s + i);
                        let next = if let Some(res) = self.try_concat_overload(acc, rhs) {
                            match res {
                                Ok(nv) => nv,
                                Err(e) => {
                                    self.heap.release(acc);
                                    return Err(e);
                                }
                            }
                        } else {
                            let sa = acc.to_perl_string(&self.heap, &self.interner);
                            let sb = rhs.to_perl_string(&self.heap, &self.interner);
                            let mut tmp = String::with_capacity(sa.len() + sb.len());
                            tmp.push_str(&sa);
                            tmp.push_str(&sb);
                            self.heap.alloc_str(tmp)
                        };
                        self.heap.release(acc);
                        acc = next;
                    }
                    self.set_reg_owned(base, dst, acc);
                    return Ok(());
                }
                let mut suffix = String::new();
                for i in 0..c {
                    let v = self.reg_at(base + s + i);
                    suffix.push_str(&v.to_perl_string(&self.heap, &self.interner));
                }
                if let Some(did) = dst_v.as_heap() {
                    if self.heap.rc_of(did) == 1 {
                        if let Some((is_ascii, new_len)) = self.heap.append_str_in_place(did, &suffix) {
                            if is_ascii {
                                self.ascii_str_cache = Some((did, self.heap.slot_gen(did), new_len));
                            } else if self.ascii_str_cache.is_some_and(|(cid, _, _)| cid == did) {
                                self.ascii_str_cache = None;
                            }
                            return Ok(());
                        }
                    }
                }
                let mut out = dst_v.to_perl_string(&self.heap, &self.interner).into_owned();
                out.push_str(&suffix);
                let nv = self.heap.alloc_str(out);
                self.set_reg_owned(base, dst, nv);
            }
            Op::ConcatRange { dst, start, count, is_bytes } => {
                let s = start as usize;
                let c = count as usize;
                if !is_bytes
                    && c >= 2
                    && !self.overloads.is_empty()
                    && (0..c).any(|i| self.is_overloaded(self.reg_at(base + s + i)))
                {
                    let mut acc = self.reg_at(base + s);
                    self.heap.retain(acc);
                    for i in 1..c {
                        let rhs = self.reg_at(base + s + i);
                        let next = if let Some(res) = self.try_concat_overload(acc, rhs) {
                            match res {
                                Ok(nv) => nv,
                                Err(e) => {
                                    self.heap.release(acc);
                                    return Err(e);
                                }
                            }
                        } else {
                            if acc.is_undef() || rhs.is_undef() {
                                let fidx = self.frames.len() - 1;
                                if let Err(e) = self.emit_uninit_concat_warning(fidx) {
                                    self.heap.release(acc);
                                    return Err(e);
                                }
                            }
                            let sa = acc.to_perl_string(&self.heap, &self.interner);
                            let sb = rhs.to_perl_string(&self.heap, &self.interner);
                            let mut tmp = String::with_capacity(sa.len() + sb.len());
                            tmp.push_str(&sa);
                            tmp.push_str(&sb);
                            self.heap.alloc_str(tmp)
                        };
                        self.heap.release(acc);
                        acc = next;
                    }
                    self.set_reg_owned(base, dst, acc);
                    return Ok(());
                }
                if (0..c).any(|i| self.reg_at(base + s + i).is_undef()) {
                    let fidx = self.frames.len() - 1;
                    let undef_r = (0..c)
                        .find(|&i| self.reg_at(base + s + i).is_undef())
                        .map(|i| (s + i) as Reg);
                    self.emit_uninit_concat_warning_ctx(fidx, fid, ip, base, undef_r)?;
                }
                let mut out = String::new();
                for i in 0..c {
                    let v = self.reg_at(base + s + i);
                    if is_bytes {
                        let sv = if !self.overloads.is_empty() && self.is_overloaded(v) {
                            self.overload_to_perl_string(v)?
                        } else {
                            v.to_perl_string(&self.heap, &self.interner).into_owned()
                        };
                        for b in perl_raw_bytes(&sv) {
                            out.push(b as char);
                        }
                    } else if !self.overloads.is_empty() && self.is_overloaded(v) {
                        let sv = self.overload_to_perl_string(v)?;
                        out.push_str(&sv);
                    } else {
                        out.push_str(&v.to_perl_string(&self.heap, &self.interner));
                    }
                }
                let nv = self.heap.alloc_str_val(&out);
                self.set_reg_owned(base, dst, nv);
            }
            Op::RepeatList { dst, count_reg, ctx } => {
                self.exec_repeat_list_op(base, dst, count_reg, ctx)?;
            }
            Op::Repeat { dst, a, b, .. } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "x") {
                        let rv = res?;
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                }
                if !va.is_defined(&self.heap) || !vb.is_defined(&self.heap) {
                    self.emit_uninit_op_warning(fidx, "repeat (x)")?;
                }
                let rf = vb.to_f64(&self.heap);
                let n = if !rf.is_finite() {
                    0usize
                } else {
                    let raw_n = vb.to_i64(&self.heap);
                    if raw_n < 0 {
                        let fidx = self.frames.len() - 1;
                        let warn_on = (self.frame_at(fidx).warnings_mask & warn_flags::MISC) != 0
                            || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
                        if warn_on {
                            let msg = self.err_at("Negative repeat count does nothing");
                            self.emit_runtime_warning(msg)?;
                        }
                    }
                    raw_n.max(0) as usize
                };
                let repeated = if !self.overloads.is_empty() && self.is_overloaded(va) {
                    let sa = self.overload_to_perl_string(va)?;
                    if sa.len().saturating_mul(n) > 256 * 1024 * 1024 {
                        return Err("Out of memory during string repeat".to_owned());
                    }
                    sa.repeat(n)
                } else {
                    let sa = va.to_perl_string(&self.heap, &self.interner);
                    if sa.len().saturating_mul(n) > 256 * 1024 * 1024 {
                        return Err("Out of memory during string repeat".to_owned());
                    }
                    sa.repeat(n)
                };
                let nv = self.heap.alloc_str(repeated);
                self.set_reg_owned(base, dst, nv);
            }

            // Comparisons (classic Perl true=1, false="")
            Op::NumEq { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "==") {
                        let rv = res?;
                        let t = self.overload_is_truthy(rv)?;
                        self.heap.release(rv);
                        self.set_reg_owned(base, dst, if t { Value::ONE } else { Value::FALSE });
                        return Ok(());
                    }
                }
                let eq = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                    ia == ib
                } else if let (Some(ia), Some(ib)) = (self.as_exact_bigint_i128(va), self.as_exact_bigint_i128(vb)) {
                    ia == ib
                } else {
                    let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                    let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                    fa == fb
                };
                self.set_reg_owned(base, dst, if eq { Value::ONE } else { Value::FALSE });
            }
            Op::NumNe { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "!=") {
                        let rv = res?;
                        let t = self.overload_is_truthy(rv)?;
                        self.heap.release(rv);
                        self.set_reg_owned(base, dst, if t { Value::ONE } else { Value::FALSE });
                        return Ok(());
                    }
                }
                let ne = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                    ia != ib
                } else if let (Some(ia), Some(ib)) = (self.as_exact_bigint_i128(va), self.as_exact_bigint_i128(vb)) {
                    ia != ib
                } else {
                    let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                    let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                    fa != fb
                };
                self.set_reg_owned(base, dst, if ne { Value::ONE } else { Value::FALSE });
            }
            Op::NumLt { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "<") {
                        let rv = res?;
                        let t = self.overload_is_truthy(rv)?;
                        self.heap.release(rv);
                        self.set_reg_owned(base, dst, if t { Value::ONE } else { Value::FALSE });
                        return Ok(());
                    }
                }
                let lt = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                    ia < ib
                } else if let (Some(ia), Some(ib)) = (self.as_exact_bigint_i128(va), self.as_exact_bigint_i128(vb)) {
                    ia < ib
                } else {
                    let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                    let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                    fa < fb
                };
                self.set_reg_owned(base, dst, if lt { Value::ONE } else { Value::FALSE });
            }
            Op::NumLe { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "<=") {
                        let rv = res?;
                        let t = self.overload_is_truthy(rv)?;
                        self.heap.release(rv);
                        self.set_reg_owned(base, dst, if t { Value::ONE } else { Value::FALSE });
                        return Ok(());
                    }
                }
                let le = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                    ia <= ib
                } else if let (Some(ia), Some(ib)) = (self.as_exact_bigint_i128(va), self.as_exact_bigint_i128(vb)) {
                    ia <= ib
                } else {
                    let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                    let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                    fa <= fb
                };
                self.set_reg_owned(base, dst, if le { Value::ONE } else { Value::FALSE });
            }
            Op::NumGt { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, ">") {
                        let rv = res?;
                        let t = self.overload_is_truthy(rv)?;
                        self.heap.release(rv);
                        self.set_reg_owned(base, dst, if t { Value::ONE } else { Value::FALSE });
                        return Ok(());
                    }
                }
                let gt = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                    ia > ib
                } else if let (Some(ia), Some(ib)) = (self.as_exact_bigint_i128(va), self.as_exact_bigint_i128(vb)) {
                    ia > ib
                } else {
                    let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                    let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                    fa > fb
                };
                self.set_reg_owned(base, dst, if gt { Value::ONE } else { Value::FALSE });
            }
            Op::NumGe { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, ">=") {
                        let rv = res?;
                        let t = self.overload_is_truthy(rv)?;
                        self.heap.release(rv);
                        self.set_reg_owned(base, dst, if t { Value::ONE } else { Value::FALSE });
                        return Ok(());
                    }
                }
                let ge = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                    ia >= ib
                } else if let (Some(ia), Some(ib)) = (self.as_exact_bigint_i128(va), self.as_exact_bigint_i128(vb)) {
                    ia >= ib
                } else {
                    let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                    let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                    fa >= fb
                };
                self.set_reg_owned(base, dst, if ge { Value::ONE } else { Value::FALSE });
            }
            Op::NumCmp { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "<=>") {
                        let rv = res?;
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                }
                let out = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                    Value::from_i48_unchecked(ia.cmp(&ib) as i64)
                } else if let (Some(ia), Some(ib)) = (self.as_exact_bigint_i128(va), self.as_exact_bigint_i128(vb)) {
                    Value::from_i48_unchecked(ia.cmp(&ib) as i64)
                } else {
                    let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                    let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                    if fa.is_nan() || fb.is_nan() {
                        Value::UNDEF
                    } else if fa < fb {
                        Value::from_i48_unchecked(-1)
                    } else if fa > fb {
                        Value::from_i48_unchecked(1)
                    } else {
                        Value::ZERO
                    }
                };
                self.set_reg_owned(base, dst, out);
            }
            Op::ConcatBytes { dst, a, b } => {
                let sa = self.reg_at(base + a as usize).to_perl_string(&self.heap, &self.interner);
                let sb = self.reg_at(base + b as usize).to_perl_string(&self.heap, &self.interner);
                let ba = perl_raw_bytes(&sa);
                let bb = perl_raw_bytes(&sb);
                let mut out = String::with_capacity(ba.len() + bb.len());
                for byte in ba.into_iter().chain(bb.into_iter()) {
                    out.push(byte as char);
                }
                let nv = self.heap.alloc_str(out);
                self.set_reg_owned(base, dst, nv);
            }
            Op::StrEqBytes { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                let ua = crate::stdlib::is_utf8_flagged(self, va);
                let ub = crate::stdlib::is_utf8_flagged(self, vb);
                let sa = va.to_perl_string(&self.heap, &self.interner);
                let sb = vb.to_perl_string(&self.heap, &self.interner);
                let eq = crate::builtins::perl_str_to_raw_bytes(&sa, ua)
                    == crate::builtins::perl_str_to_raw_bytes(&sb, ub);
                self.set_reg_owned(base, dst, if eq { Value::ONE } else { Value::FALSE });
            }
            Op::MakeLvalueSubstr { dst, target, off, len } => {
                let tv = self.reg_at(base + target as usize);
                let off_v = self.reg_at(base + off as usize).to_i64(&self.heap);
                let len_v = if len == u16::MAX {
                    None
                } else {
                    let lv = self.reg_at(base + len as usize);
                    if lv.is_defined(&self.heap) {
                        Some(lv.to_i64(&self.heap))
                    } else {
                        None
                    }
                };
                let tid = if let Some(raw_id) = tv.as_heap() {
                    let id = match self.heap.get(raw_id) {
                        Some(HeapObj::Ref(inner)) => *inner,
                        Some(HeapObj::WeakRef(inner, gen)) if self.heap.is_alive_gen(*inner, *gen) => *inner,
                        _ => raw_id,
                    };
                    self.heap.retain_id(id);
                    id
                } else {
                    self.heap.alloc(HeapObj::ScalarCell(tv))
                };
                self.has_lvalue_substr = true;
                let id = self.heap.alloc(HeapObj::LvalueSubstr {
                    target: tid,
                    offset: off_v,
                    len: len_v,
                    is_vec: false,
                });
                self.set_reg_owned(base, dst, Value::from_heap(id));
            }
            Op::MakeLvalueVec { dst, target, off, bits } => {
                let tv = self.reg_at(base + target as usize);
                let off_val = self.reg_at(base + off as usize);
                let off_v = if let Some(bi) = off_val.as_exact_i128(&self.heap) {
                    if bi > i64::MAX as i128 {
                        i64::MAX
                    } else if bi < i64::MIN as i128 {
                        i64::MIN
                    } else {
                        bi as i64
                    }
                } else {
                    let f = off_val.to_f64(&self.heap);
                    if f >= 9.0e15 {
                        i64::MAX
                    } else {
                        off_val.to_i64(&self.heap)
                    }
                };
                let bits_v = self.reg_at(base + bits as usize).to_i64(&self.heap);
                let tid = if let Some(raw_id) = tv.as_heap() {
                    let id = match self.heap.get(raw_id) {
                        Some(HeapObj::Ref(inner)) => *inner,
                        Some(HeapObj::WeakRef(inner, gen)) if self.heap.is_alive_gen(*inner, *gen) => *inner,
                        _ => raw_id,
                    };
                    self.heap.retain_id(id);
                    id
                } else {
                    self.heap.alloc(HeapObj::ScalarCell(tv))
                };
                self.has_lvalue_substr = true;
                let id = self.heap.alloc(HeapObj::LvalueSubstr {
                    target: tid,
                    offset: off_v,
                    len: Some(bits_v),
                    is_vec: true,
                });
                self.set_reg_owned(base, dst, Value::from_heap(id));
            }
            Op::MakeConstRef { dst, kind } => {
                let cid = if kind == 3 {
                    let val = self.reg_at(base + dst as usize);
                    let c = self.heap.alloc_cell(val);
                    self.set_readonly(c, true);
                    c
                } else {
                    let c = self.get_sv_const_cell(kind);
                    self.heap.retain_id(c);
                    c
                };
                let rid = self.heap.alloc(HeapObj::Ref(cid));
                self.set_reg_owned(base, dst, Value::from_heap(rid));
            }
            Op::PushLvalueElem { target, key, is_hash, .. } => {
                let mut tv = self.reg_at(base + target as usize);
                if key == Reg::MAX {
                    let cid_opt = tv.as_heap().map(|id| match self.heap.get(id) {
                        Some(HeapObj::Ref(inner)) => *inner,
                        _ => id,
                    });
                    if let Some(cid) = cid_opt {
                        self.heap.retain_id(cid);
                        let eid = self.heap.alloc(HeapObj::LvalueElem {
                            container: cid,
                            key: Value::UNDEF,
                            is_hash: false,
                        });
                        self.list_buf.push(Value::from_heap(eid));
                    } else {
                        self.list_buf.push(Value::UNDEF);
                    }
                } else {
                    let kv = self.reg_at(base + key as usize);
                    if tv.is_undef() {
                        let rv = if is_hash {
                            self.heap.alloc_hash_ref(PerlHash::new())
                        } else {
                            let v = self.heap.take_scratch_vec();
                            self.heap.alloc_array_ref(v)
                        };
                        self.set_reg_owned(base, target, rv);
                        tv = rv;
                    }
                    let raw_cid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                    let resolved_cid = if is_hash {
                        self.resolve_sym_hash_target(tv, raw_cid)?
                    } else {
                        raw_cid
                    };
                    if let Some(cid) = resolved_cid {
                        if !is_hash {
                            let idx = kv.to_i64(&self.heap);
                            let existing_lv = match self.heap.get(cid) {
                                Some(HeapObj::Array(arr)) => {
                                    let eff = if idx < 0 { arr.len() as i64 + idx } else { idx };
                                    if eff >= 0 && (eff as usize) < arr.len() {
                                        let ev = arr[eff as usize];
                                        if let Some(eid) = ev.as_heap() {
                                            if matches!(self.heap.get(eid), Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })) {
                                                Some(ev)
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                }
                                _ => None,
                            };
                            if let Some(ev) = existing_lv {
                                self.heap.retain(ev);
                                self.list_buf.push(ev);
                                return Ok(());
                            }
                        }
                        self.heap.retain_id(cid);
                        self.heap.retain(kv);
                        let eid = self.heap.alloc(HeapObj::LvalueElem { container: cid, key: kv, is_hash });
                        self.list_buf.push(Value::from_heap(eid));
                    } else {
                        self.heap.retain(Value::UNDEF);
                        self.list_buf.push(Value::UNDEF);
                    }
                }
            }
            Op::StrEq { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "eq") {
                        let rv = res?;
                        let t = self.overload_is_truthy(rv)?;
                        self.heap.release(rv);
                        self.set_reg_owned(base, dst, if t { Value::ONE } else { Value::FALSE });
                        return Ok(());
                    }
                }
                let eq = if !self.overloads.is_empty() && (self.is_overloaded(va) || self.is_overloaded(vb)) {
                    self.overload_to_perl_string(va)? == self.overload_to_perl_string(vb)?
                } else {
                    va.to_perl_string(&self.heap, &self.interner)
                        == vb.to_perl_string(&self.heap, &self.interner)
                };
                self.set_reg_owned(base, dst, if eq { Value::ONE } else { Value::FALSE });
            }
            Op::StrNe { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "ne") {
                        let rv = res?;
                        let t = self.overload_is_truthy(rv)?;
                        self.heap.release(rv);
                        self.set_reg_owned(base, dst, if t { Value::ONE } else { Value::FALSE });
                        return Ok(());
                    }
                }
                let ne = if !self.overloads.is_empty() && (self.is_overloaded(va) || self.is_overloaded(vb)) {
                    self.overload_to_perl_string(va)? != self.overload_to_perl_string(vb)?
                } else {
                    va.to_perl_string(&self.heap, &self.interner)
                        != vb.to_perl_string(&self.heap, &self.interner)
                };
                self.set_reg_owned(base, dst, if ne { Value::ONE } else { Value::FALSE });
            }
            Op::StrLt { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "lt") {
                        let rv = res?;
                        let t = self.overload_is_truthy(rv)?;
                        self.heap.release(rv);
                        self.set_reg_owned(base, dst, if t { Value::ONE } else { Value::FALSE });
                        return Ok(());
                    }
                }
                let lt = if !self.overloads.is_empty() && (self.is_overloaded(va) || self.is_overloaded(vb)) {
                    self.overload_to_perl_string(va)? < self.overload_to_perl_string(vb)?
                } else {
                    va.to_perl_string(&self.heap, &self.interner)
                        < vb.to_perl_string(&self.heap, &self.interner)
                };
                self.set_reg_owned(base, dst, if lt { Value::ONE } else { Value::FALSE });
            }
            Op::StrLe { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "le") {
                        let rv = res?;
                        let t = self.overload_is_truthy(rv)?;
                        self.heap.release(rv);
                        self.set_reg_owned(base, dst, if t { Value::ONE } else { Value::FALSE });
                        return Ok(());
                    }
                }
                let le = if !self.overloads.is_empty() && (self.is_overloaded(va) || self.is_overloaded(vb)) {
                    self.overload_to_perl_string(va)? <= self.overload_to_perl_string(vb)?
                } else {
                    va.to_perl_string(&self.heap, &self.interner)
                        <= vb.to_perl_string(&self.heap, &self.interner)
                };
                self.set_reg_owned(base, dst, if le { Value::ONE } else { Value::FALSE });
            }
            Op::StrGt { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "gt") {
                        let rv = res?;
                        let t = self.overload_is_truthy(rv)?;
                        self.heap.release(rv);
                        self.set_reg_owned(base, dst, if t { Value::ONE } else { Value::FALSE });
                        return Ok(());
                    }
                }
                let gt = if !self.overloads.is_empty() && (self.is_overloaded(va) || self.is_overloaded(vb)) {
                    self.overload_to_perl_string(va)? > self.overload_to_perl_string(vb)?
                } else {
                    va.to_perl_string(&self.heap, &self.interner)
                        > vb.to_perl_string(&self.heap, &self.interner)
                };
                self.set_reg_owned(base, dst, if gt { Value::ONE } else { Value::FALSE });
            }
            Op::StrGe { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "ge") {
                        let rv = res?;
                        let t = self.overload_is_truthy(rv)?;
                        self.heap.release(rv);
                        self.set_reg_owned(base, dst, if t { Value::ONE } else { Value::FALSE });
                        return Ok(());
                    }
                }
                let ge = if !self.overloads.is_empty() && (self.is_overloaded(va) || self.is_overloaded(vb)) {
                    self.overload_to_perl_string(va)? >= self.overload_to_perl_string(vb)?
                } else {
                    va.to_perl_string(&self.heap, &self.interner)
                        >= vb.to_perl_string(&self.heap, &self.interner)
                };
                self.set_reg_owned(base, dst, if ge { Value::ONE } else { Value::FALSE });
            }
            Op::StrCmp { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !self.overloads.is_empty() {
                    if let Some(res) = self.call_binop_overload(va, vb, "cmp") {
                        let rv = res?;
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                }
                let c = if !self.overloads.is_empty() && (self.is_overloaded(va) || self.is_overloaded(vb)) {
                    self.overload_to_perl_string(va)?.cmp(&self.overload_to_perl_string(vb)?)
                } else {
                    va.to_perl_string(&self.heap, &self.interner)
                        .cmp(&vb.to_perl_string(&self.heap, &self.interner))
                };
                let r = match c {
                    std::cmp::Ordering::Less => -1,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                };
                self.set_reg_owned(base, dst, Value::from_i48_unchecked(r));
            }
            Op::BitAnd { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !va.is_defined(&self.heap) || !vb.is_defined(&self.heap) {
                    self.emit_uninit_op_warning(fidx, "bitwise and (&)")?;
                }
                let sa_flag = va.is_small_str() || matches!(va.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                let sb_flag = vb.is_small_str() || matches!(vb.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                if sa_flag && sb_flag {
                    let sa = va.to_perl_string(&self.heap, &self.interner);
                    let sb = vb.to_perl_string(&self.heap, &self.interner);
                    let res = crate::value::perl_str_bitwise(0, &sa, &sb);
                    let rv = self.heap.alloc_str_val(&res);
                    self.set_reg_owned(base, dst, rv);
                } else {
                    let r = Value::from_i128(
                        (va.to_u64(&self.heap) & vb.to_u64(&self.heap)) as i128,
                        &mut self.heap,
                    );
                    self.set_reg_owned(base, dst, r);
                }
            }
            Op::BitOr { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                let sa_flag = va.is_small_str() || matches!(va.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                let sb_flag = vb.is_small_str() || matches!(vb.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                if sa_flag && sb_flag {
                    let sa = va.to_perl_string(&self.heap, &self.interner);
                    let sb = vb.to_perl_string(&self.heap, &self.interner);
                    let res = crate::value::perl_str_bitwise(1, &sa, &sb);
                    let rv = self.heap.alloc_str_val(&res);
                    self.set_reg_owned(base, dst, rv);
                } else {
                    let r = Value::from_i128(
                        (va.to_u64(&self.heap) | vb.to_u64(&self.heap)) as i128,
                        &mut self.heap,
                    );
                    self.set_reg_owned(base, dst, r);
                }
            }
            Op::BitXor { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                let sa_flag = va.is_small_str() || matches!(va.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                let sb_flag = vb.is_small_str() || matches!(vb.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                if sa_flag && sb_flag {
                    let sa = va.to_perl_string(&self.heap, &self.interner);
                    let sb = vb.to_perl_string(&self.heap, &self.interner);
                    let res = crate::value::perl_str_bitwise(2, &sa, &sb);
                    let rv = self.heap.alloc_str_val(&res);
                    self.set_reg_owned(base, dst, rv);
                } else {
                    let r = Value::from_i128(
                        ((va.to_i64(&self.heap) as u64) ^ (vb.to_i64(&self.heap) as u64)) as i128,
                        &mut self.heap,
                    );
                    self.set_reg_owned(base, dst, r);
                }
            }
            Op::BitNot { dst, src } => {
                let vs = self.reg_at(base + src as usize);
                let s_flag = vs.is_small_str() || matches!(vs.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                if s_flag {
                    let sa = vs.to_perl_string(&self.heap, &self.interner);
                    let res = crate::value::perl_str_bitwise(3, &sa, "");
                    let rv = self.heap.alloc_str_val(&res);
                    self.set_reg_owned(base, dst, rv);
                } else {
                    let r = Value::from_i128((!(vs.to_i64(&self.heap) as u64)) as i128, &mut self.heap);
                    self.set_reg_owned(base, dst, r);
                }
            }
            Op::BitNotInt { dst, src } => {
                let vs = self.reg_at(base + src as usize);
                let r = Value::from_i128((!vs.to_i64(&self.heap)) as i128, &mut self.heap);
                self.set_reg_owned(base, dst, r);
            }
            Op::BitAndInt { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                let r = Value::from_i128(
                    (va.to_i64(&self.heap) & vb.to_i64(&self.heap)) as i128,
                    &mut self.heap,
                );
                self.set_reg_owned(base, dst, r);
            }
            Op::BitOrInt { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                let r = Value::from_i128(
                    (va.to_i64(&self.heap) | vb.to_i64(&self.heap)) as i128,
                    &mut self.heap,
                );
                self.set_reg_owned(base, dst, r);
            }
            Op::BitXorInt { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                let r = Value::from_i128(
                    (va.to_i64(&self.heap) ^ vb.to_i64(&self.heap)) as i128,
                    &mut self.heap,
                );
                self.set_reg_owned(base, dst, r);
            }
            Op::BitAndNum { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                let r = Value::from_i128(
                    ((va.to_i64(&self.heap) as u64) & (vb.to_i64(&self.heap) as u64)) as i128,
                    &mut self.heap,
                );
                self.set_reg_owned(base, dst, r);
            }
            Op::BitOrNum { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                let r = Value::from_i128(
                    ((va.to_i64(&self.heap) as u64) | (vb.to_i64(&self.heap) as u64)) as i128,
                    &mut self.heap,
                );
                self.set_reg_owned(base, dst, r);
            }
            Op::BitXorNum { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                let r = Value::from_i128(
                    ((va.to_i64(&self.heap) as u64) ^ (vb.to_i64(&self.heap) as u64)) as i128,
                    &mut self.heap,
                );
                self.set_reg_owned(base, dst, r);
            }
            Op::BitNotNum { dst, src } => {
                let vs = self.reg_at(base + src as usize);
                let r = Value::from_i128((!(vs.to_i64(&self.heap) as u64)) as i128, &mut self.heap);
                self.set_reg_owned(base, dst, r);
            }
            Op::StrBitAnd { dst, a, b } => {
                let sa = self.reg_at(base + a as usize).to_perl_string(&self.heap, &self.interner);
                let sb = self.reg_at(base + b as usize).to_perl_string(&self.heap, &self.interner);
                let res = crate::value::perl_str_bitwise(0, &sa, &sb);
                let rv = self.heap.alloc_str_val(&res);
                self.set_reg_owned(base, dst, rv);
            }
            Op::StrBitOr { dst, a, b } => {
                let sa = self.reg_at(base + a as usize).to_perl_string(&self.heap, &self.interner);
                let sb = self.reg_at(base + b as usize).to_perl_string(&self.heap, &self.interner);
                let res = crate::value::perl_str_bitwise(1, &sa, &sb);
                let rv = self.heap.alloc_str_val(&res);
                self.set_reg_owned(base, dst, rv);
            }
            Op::StrBitXor { dst, a, b } => {
                let sa = self.reg_at(base + a as usize).to_perl_string(&self.heap, &self.interner);
                let sb = self.reg_at(base + b as usize).to_perl_string(&self.heap, &self.interner);
                let res = crate::value::perl_str_bitwise(2, &sa, &sb);
                let rv = self.heap.alloc_str_val(&res);
                self.set_reg_owned(base, dst, rv);
            }
            Op::StrBitNot { dst, src } => {
                let sa = self.reg_at(base + src as usize).to_perl_string(&self.heap, &self.interner);
                let res = crate::value::perl_str_bitwise(3, &sa, "");
                let rv = self.heap.alloc_str_val(&res);
                self.set_reg_owned(base, dst, rv);
            }
            Op::Isa { dst, obj, class } => {
                let ov = self.reg_at(base + obj as usize);
                let cv = self.reg_at(base + class as usize);
                let blessed_pkg = ov
                    .as_blessable_or_target(&self.heap)
                    .and_then(|tid| self.heap.blessed(tid));
                let hit = if let Some(bpkg) = blessed_pkg {
                    let target_name = cv.to_perl_string(&self.heap, &self.interner).into_owned();
                    let mro = self.linear_isa(bpkg);
                    let mut custom_code = None;
                    for &cls in &mro {
                        if cls == SymId::UNIVERSAL {
                            break;
                        }
                        if let Some(code) = self.find_sub_in_pkg(cls, SymId::ISA_METHOD) {
                            custom_code = Some(code);
                            break;
                        }
                    }
                    if let Some(code) = custom_code {
                        self.heap.retain(ov);
                        self.heap.retain(cv);
                        let rv = self.call_value(code, vec![ov, cv], Context::Scalar)?;
                        let t = rv.is_truthy(&self.heap);
                        self.heap.release(rv);
                        t
                    } else {
                        mro.iter().any(|&p| self.interner.resolve(p) == target_name)
                    }
                } else {
                    false
                };
                self.set_reg_owned(base, dst, if hit { Value::ONE } else { Value::FALSE });
            }
            Op::Shl { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !va.is_defined(&self.heap) || !vb.is_defined(&self.heap) {
                    self.emit_uninit_op_warning(fidx, "left bitshift (<<)")?;
                }
                let u = va.to_i64(&self.heap) as u64;
                let sh = vb.to_f64(&self.heap);
                let res = if !sh.is_finite() || sh >= 64.0 || sh <= -64.0 {
                    0u64
                } else {
                    let n = sh as i32;
                    if n >= 0 {
                        u.checked_shl(n as u32).unwrap_or(0)
                    } else {
                        u.checked_shr((-n) as u32).unwrap_or(0)
                    }
                };
                let r = Value::from_i128(res as i128, &mut self.heap);
                self.set_reg_owned(base, dst, r);
            }
            Op::Shr { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                if !va.is_defined(&self.heap) || !vb.is_defined(&self.heap) {
                    self.emit_uninit_op_warning(fidx, "right bitshift (>>)")?;
                }
                let u = va.to_i64(&self.heap) as u64;
                let sh = vb.to_f64(&self.heap);
                let res = if !sh.is_finite() || sh >= 64.0 || sh <= -64.0 {
                    0u64
                } else {
                    let n = sh as i32;
                    if n >= 0 {
                        u.checked_shr(n as u32).unwrap_or(0)
                    } else {
                        u.checked_shl((-n) as u32).unwrap_or(0)
                    }
                };
                let r = Value::from_i128(res as i128, &mut self.heap);
                self.set_reg_owned(base, dst, r);
            }
            Op::Not { dst, src } => {
                let v = self.reg_at(base + src as usize);
                let t = if !self.overloads.is_empty() && self.is_overloaded(v) {
                    self.overload_is_truthy(v)?
                } else {
                    v.is_truthy(&self.heap)
                };
                self.set_reg_owned(base, dst, if !t { Value::ONE } else { Value::FALSE });
            }
            Op::IsDefined { dst, src } => {
                let sv = self.reg_at(base + src as usize);
                let d = if let Some(vid) = sv.as_heap() {
                    match self.heap.get(vid) {
                        Some(HeapObj::WeakRef(tid, gen)) => self.heap.is_alive_gen(*tid, *gen),
                        Some(HeapObj::Closure { func_id: u32::MAX, .. }) => false,
                        _ => true,
                    }
                } else {
                    sv.is_defined(&self.heap)
                };
                self.set_reg_owned(base, dst, if d { Value::ONE } else { Value::FALSE });
            }
            Op::SubExists { dst, src } => {
                let sv = self.reg_at(base + src as usize);
                let ex = sv.as_heap().is_some_and(|vid| {
                    matches!(self.heap.get(vid), Some(HeapObj::Closure { .. }))
                });
                self.set_reg_owned(base, dst, if ex { Value::ONE } else { Value::FALSE });
            }
            Op::IsDefinedGlob { dst, src } => {
                let sv = self.reg_at(base + src as usize);
                let d = if let Some(vid) = sv.as_heap() {
                    match self.heap.get(vid) {
                        Some(HeapObj::Glob(_)) => true,
                        Some(HeapObj::Ref(tid)) => matches!(self.heap.get(*tid), Some(HeapObj::Glob(_))),
                        _ => {
                            let s = sv.to_perl_string(&self.heap, &self.interner);
                            self.is_glob_name_defined(&s)
                        }
                    }
                } else if sv.is_defined(&self.heap) {
                    let s = sv.to_perl_string(&self.heap, &self.interner);
                    self.is_glob_name_defined(&s)
                } else {
                    false
                };
                self.set_reg_owned(base, dst, if d { Value::ONE } else { Value::FALSE });
            }
            Op::Xor { dst, a, b } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                let ba = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_is_truthy(va)? } else { va.is_truthy(&self.heap) };
                let bb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_is_truthy(vb)? } else { vb.is_truthy(&self.heap) };
                self.set_reg_owned(base, dst, if ba ^ bb { Value::ONE } else { Value::FALSE });
            }

            // Control flow
            Op::Jump { target } => {
                self.frames[fidx].ip = target as usize;
            }
            Op::JumpIfTrue { cond, target } => {
                let v = self.reg_at(base + cond as usize);
                let t = if !self.overloads.is_empty() && self.is_overloaded(v) {
                    self.overload_is_truthy(v)?
                } else {
                    v.is_truthy(&self.heap)
                };
                if t {
                    self.frames[fidx].ip = target as usize;
                }
            }
            Op::JumpIfFalse { cond, target } => {
                let v = self.reg_at(base + cond as usize);
                let t = if !self.overloads.is_empty() && self.is_overloaded(v) {
                    self.overload_is_truthy(v)?
                } else {
                    v.is_truthy(&self.heap)
                };
                if !t {
                    self.frames[fidx].ip = target as usize;
                }
            }
            Op::JumpIfDefined { cond, target } => {
                if self.reg_at(base + cond as usize).is_defined(&self.heap) {
                    self.frames[fidx].ip = target as usize;
                }
            }
            Op::JumpUnlessNumCmp { cmp, a, b, target } => {
                let va = self.reg_at(base + a as usize);
                let vb = self.reg_at(base + b as usize);
                let ok = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                    match cmp {
                        0 => ia < ib,
                        1 => ia <= ib,
                        2 => ia > ib,
                        3 => ia >= ib,
                        4 => ia == ib,
                        _ => ia != ib,
                    }
                } else {
                    let fa = va.to_f64(&self.heap);
                    let fb = vb.to_f64(&self.heap);
                    if cmp == 1 && (!fa.is_finite() || !fb.is_finite()) {
                        if let Some(Op::ForIntStep { idx, limit, inclusive: true, .. }) =
                            self.subs[fid].ops.get((target as usize).saturating_sub(1))
                        {
                            if *idx == a && *limit == b {
                                return Err(self.err_at("Range iterator outside integer range"));
                            }
                        }
                    }
                    match cmp {
                        0 => fa < fb,
                        1 => fa <= fb,
                        2 => fa > fb,
                        3 => fa >= fb,
                        4 => fa == fb,
                        _ => fa != fb,
                    }
                };
                if !ok {
                    self.frames[fidx].ip = target as usize;
                }
            }
            Op::ForIntStep { idx, limit, step, inclusive, loop_target } => {
                let next = self.reg_at(base + idx as usize).to_f64(&self.heap) + step as f64;
                let lim = self.reg_at(base + limit as usize).to_f64(&self.heap);
                let nv = self.num_to_value(next);
                self.set_reg_owned(base, idx, nv);
                let keep = if step >= 0 {
                    if inclusive { next <= lim } else { next < lim }
                } else if inclusive {
                    next >= lim
                } else {
                    next > lim
                };
                if keep {
                    self.frames[fidx].ip = loop_target as usize;
                }
            }
            Op::ForeachIter { idx_reg, list_arr, item_dst, end_target } => {
                let idx = self.reg_at(base + idx_reg as usize).as_inline_int().unwrap_or(0) as usize;
                let mut arr_v = self.reg_at(base + list_arr as usize);
                if idx == 0 && !self.overloads.is_empty() {
                    if let Some(ov) = self.resolve_overload_container(arr_v, false)? {
                        self.set_reg_owned(base, list_arr, ov);
                        arr_v = ov;
                    }
                }
                let target_id = arr_v.as_ref_target(&self.heap).or_else(|| arr_v.as_heap());
                let mut tied_item: Option<Value> = None;
                let mut is_tied = false;
                if let Some(tid) = target_id {
                    if let Some(tie_obj) = self.tied_arrays.get_live(tid, &self.heap) {
                        is_tied = true;
                        let sz = match crate::builtins::call_tied_method_opt(
                            self,
                            tie_obj,
                            SymId::FETCHSIZE,
                            &[],
                            Context::Scalar,
                        ) {
                            Some(r) => r?.to_i64(&self.heap).max(0) as usize,
                            None => 0,
                        };
                        if idx < sz {
                            let iv = Value::from_i48_unchecked(idx as i64);
                            let v = match crate::builtins::call_tied_method_opt(
                                self,
                                tie_obj,
                                SymId::FETCH,
                                &[iv],
                                Context::Scalar,
                            ) {
                                Some(r) => r?,
                                None => Value::UNDEF,
                            };
                            tied_item = Some(v);
                        }
                    }
                }
                if is_tied {
                    if let Some(it) = tied_item {
                        self.regs[base + idx_reg as usize] = Value::from_i48_unchecked(idx as i64 + 1);
                        self.set_reg_owned(base, item_dst, it);
                    } else {
                        self.frames[fidx].ip = end_target as usize;
                    }
                } else {
                    let item = match target_id.and_then(|id| self.heap.get(id)) {
                        Some(HeapObj::Array(a)) if idx < a.len() => Some(a[idx]),
                        _ => None,
                    };
                    if let Some(it) = item {
                        self.regs[base + idx_reg as usize] = Value::from_i48_unchecked(idx as i64 + 1);
                        self.set_reg(base, item_dst, it);
                    } else {
                        self.frames[fidx].ip = end_target as usize;
                    }
                }
            }

            // Closures & calls
            Op::BlessConst { dst, obj, pkg } => {
                self.anonymized_stashes.remove(&pkg);
                let ov = self.reg_at(base + obj as usize);
                if let Some(tid) = ov.as_blessable_or_target(&self.heap) {
                    if self.is_readonly(tid) {
                        return Err(self.err_at("Modification of a read-only value attempted"));
                    }
                    self.heap.set_blessed(tid, Some(pkg));
                }
                self.heap.retain(ov);
                self.set_reg_owned(base, dst, ov);
            }
            Op::MakeClosure { dst, proto_idx } => {
                let sub_id = self.subs[fid].sub_protos[proto_idx as usize];
                let descs = self.sub_at(sub_id as usize).upvalues.clone();
                let mut upvals = Vec::with_capacity(descs.len());
                for d in descs {
                    let uid = if d.is_local {
                        let v = self.reg_at(base + d.index as usize);
                        if d.is_cell {
                            if let Some(id) = v.as_heap() {
                                self.heap.retain_id(id);
                                id
                            } else {
                                self.heap.alloc_cell(v)
                            }
                        } else {
                            let cid = self.heap.alloc_cell(v);
                            cid
                        }
                    } else if let Some(&id) = self.frames[fidx].upvalues.get(d.index as usize) {
                        self.heap.retain_id(id);
                        id
                    } else {
                        self.heap.alloc_cell(Value::UNDEF)
                    };
                    upvals.push(uid);
                }
                let pkg = self.frame_at(fidx).package;
                let cid = self.heap.alloc(HeapObj::Closure {
                    func_id: sub_id,
                    upvalues: upvals,
                    package: pkg,
                });
                self.set_reg_owned(base, dst, Value::from_heap(cid));
            }
            Op::CallNamed { dst, name, pkg, ctx } => {
                let eff_ctx = self.effective_call_ctx(fidx, ip, dst, ctx);
                let cur_ip = ip.saturating_sub(1);
                let bound_code = if !self.deleted_call_bindings.is_empty() {
                    self.deleted_call_bindings.get(&(fid as u32, cur_ip)).and_then(|&gid| {
                        match self.heap.get(gid) {
                            Some(HeapObj::Glob(g)) => g.code,
                            _ => None,
                        }
                    })
                } else {
                    None
                };
                let found_code = if bound_code.is_some() {
                    bound_code
                } else {
                    self.ensure_builtin_pkg_loaded(pkg);
                    self.find_sub_in_pkg(pkg, name)
                };
                if let Some(code_val) = found_code {
                    if let Some(cid) = code_val.as_heap() {
                        let closure_info = match self.heap.get(cid) {
                            Some(HeapObj::Closure { func_id, upvalues, .. }) if (*func_id & 0x8000_0000) == 0 => {
                                Some((*func_id, upvalues.as_ptr(), upvalues.len()))
                            }
                            _ => None,
                        };
                        if let Some((fid_c, uptr, ulen)) = closure_info {
                            let upvals = if ulen == 0 {
                                Vec::new()
                            } else {
                                let slice = unsafe { std::slice::from_raw_parts(uptr, ulen) };
                                for &u in slice {
                                    self.heap.retain_id(u);
                                }
                                self.take_upval_vec(slice)
                            };
                            self.push_frame_from_list_buf(fid_c, None, upvals, Some(dst), eff_ctx)?;
                            return Ok(());
                        }
                    }
                    if bound_code.is_some() {
                        let args = std::mem::take(&mut self.list_buf);
                        let res = self.call_value(code_val, args, eff_ctx)?;
                        self.set_reg_owned(base, dst, res);
                        return Ok(());
                    }
                }
                let args = std::mem::take(&mut self.list_buf);
                let res = self.call_named_sub(pkg, name, args, eff_ctx)?;
                self.set_reg_owned(base, dst, res);
            }
            Op::CallValue { dst, callee, ctx } => {
                let cv = self.reg_at(base + callee as usize);
                let eff_ctx = self.effective_call_ctx(fidx, ip, dst, ctx);
                if let Some(cid) = cv.as_heap() {
                    let closure_info = match self.heap.get(cid) {
                        Some(HeapObj::Closure { func_id, upvalues, .. }) if (*func_id & 0x8000_0000) == 0 => {
                            Some((*func_id, upvalues.as_ptr(), upvalues.len()))
                        }
                        _ => None,
                    };
                    if let Some((fid_c, uptr, ulen)) = closure_info {
                        let upvals = if ulen == 0 {
                            Vec::new()
                        } else {
                            let slice = unsafe { std::slice::from_raw_parts(uptr, ulen) };
                            for &u in slice {
                                self.heap.retain_id(u);
                            }
                            self.take_upval_vec(slice)
                        };
                        self.push_frame_from_list_buf(fid_c, None, upvals, Some(dst), eff_ctx)?;
                        if let Some(top) = self.frames.last_mut() {
                            top.callee_id = Some(cid);
                        }
                        return Ok(());
                    }
                }
                let args = std::mem::take(&mut self.list_buf);
                let res = self.call_value(cv, args, eff_ctx)?;
                self.set_reg_owned(base, dst, res);
            }
            Op::CallMethod { dst, invocant, method, super_call, ctx } => {
                self.exec_call_method_op(fidx, ip, base, dst, invocant, method, super_call, ctx)?;
            }
            Op::CallMethodDyn { dst, invocant, method_reg, ctx } => {
                self.exec_call_method_dyn_op(fidx, ip, base, dst, invocant, method_reg, ctx)?;
            }
            Op::GotoSub { target_reg } => {
                if let Some(ret_v) = self.exec_goto_sub_op(fidx, fid, ip, base, target_reg)? {
                    *last_ret = ret_v;
                    *host_return = true;
                    return Ok(());
                }
            }
            Op::CallBuiltin { dst, id, fh_reg, ctx } => {
                let bid = BuiltinId::from_u16(id).unwrap();
                let eff_ctx = self.effective_call_ctx(fidx, ip, dst, ctx);
                if bid == BuiltinId::Bless
                    && fh_reg == u16::MAX
                    && (1..=2).contains(&self.list_buf.len())
                    && self.overloads.is_empty()
                    && self.anonymized_stashes.is_empty()
                    && self
                        .list_buf
                        .get(1)
                        .map_or(true, |&p| !p.is_undef() && p.to_perl_string(&self.heap, &self.interner).len() > 0)
                {
                    self.exec_fast_bless_op(base, dst, eff_ctx)?;
                    return Ok(());
                }
                if bid == BuiltinId::Substr
                    && (2..=4).contains(&self.list_buf.len())
                    && self.overloads.is_empty()
                    && self.tied_scalars.is_empty()
                    && self.try_fast_substr(fid, base, dst, eff_ctx)?
                {
                    return Ok(());
                }
                self.exec_call_builtin_op(bid, dst, fh_reg, ctx, eff_ctx, base)?;
            }
            Op::SortList { cmp_reg, dst, ctx } => {
                self.exec_sort_list(base, cmp_reg, dst, ctx)?;
            }
            Op::Return { src, has_val, from_list } => {
                let call_ctx = self.frames[fidx].call_ctx;
                let val = if !has_val {
                    if call_ctx == Context::List {
                        for old in self.list_buf.drain(..) { self.heap.release(old); }
                        self.list_written = true;
                    }
                    Value::UNDEF
                } else if from_list {
                    if call_ctx == Context::List {
                        self.list_written = true;
                        Value::from_i48_unchecked(self.list_buf.len() as i64)
                    } else {
                        let last = self.list_buf.pop().unwrap_or(Value::UNDEF);
                        for v in self.list_buf.drain(..) { self.heap.release(v); }
                        last
                    }
                } else {
                    let v = self.reg_at(base + src as usize);
                    self.heap.retain(v);
                    if call_ctx == Context::List && !self.list_written {
                        for old in self.list_buf.drain(..) { self.heap.release(old); }
                        self.heap.retain(v);
                        self.list_buf.push(v);
                        self.list_written = true;
                    }
                    v
                };
                let popped = self.pop_frame();
                *last_ret = val;
                if popped.return_to_host {
                    *host_return = true;
                    return Ok(());
                }
                if let Some(dr) = popped.dst_reg {
                    let caller_base = self.frames.last().unwrap().base_reg;
                    self.set_reg_owned(caller_base, dr, val);
                } else {
                    self.heap.release(val);
                }
            }

            // Regex & transliteration
            Op::MatchRegex { dst, target, rx_idx, negated, ctx } => {
                if !self.local_marks.is_empty() {
                    self.save_match_state_for_scope();
                }
                let rx = self.get_or_compile_sub_regex(fid, rx_idx)?;
                if rx.flags.match_once {
                    let cur_pkg = self.frame_at(fidx).package;
                    let cur_ip = ip.saturating_sub(1);
                    if self.match_once_fired.contains(&(cur_pkg, fid, cur_ip)) {
                        if rx.flags.global && !rx.flags.keep_pos {
                            let tv = self.reg_at(base + target as usize);
                            let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv);
                            self.pos_map.remove(&pkey);
                            self.last_match_pos = 0;
                        }
                        if ctx == Context::List {
                            for old in self.list_buf.drain(..) {
                                self.heap.release(old);
                            }
                            self.list_written = true;
                        }
                        let rv = if negated { Value::ONE } else { self.heap.alloc_str_val("") };
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                }
                if let RegexBackend::CodeEval { ref code } = rx.backend {
                    let code = code.clone();
                    let pkg = self.frame_at(fidx).package;
                    let efid = self.compile_eval_str(&code, pkg)?;
                    self.exec_func(efid, Vec::new(), Vec::new(), Context::Void)?;
                    let hit = !negated;
                    let rv = if hit { Value::ONE } else { self.heap.alloc_str(String::new()) };
                    self.set_reg_owned(base, dst, rv);
                    return Ok(());
                }
                let tv = self.reg_at(base + target as usize);
                let pos_info = if rx.flags.global || rx.flags.keep_pos || !self.pos_map.is_empty() {
                    let cur_ip = ip.saturating_sub(1);
                    let k = self.resolve_pos_key(fidx, cur_ip, target, tv);
                    let eff_tv = self.deref_lvalue_elem(tv);
                    let sig = if matches!(k, PosKey::Elem(id, _, _) if id == GcId(u32::MAX)) {
                        0
                    } else {
                        self.val_pos_sig(eff_tv)
                    };
                    Some((k, sig))
                } else {
                    None
                };
                let text_owned: Option<String> = if !self.overloads.is_empty() && self.is_overloaded(tv) {
                    Some(self.overload_to_perl_string(tv)?)
                } else if ctx != Context::List && (tv.is_small_str() || matches!(tv.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)))) {
                    None
                } else {
                    Some(tv.to_perl_string(&self.heap, &self.interner).into_owned())
                };
                let res = if let Some(ref text) = text_owned {
                    self.exec_match(&rx, text, negated, ctx, pos_info)
                } else {
                    let known_ascii = tv.as_heap().and_then(|id| self.heap.str_is_ascii(id));
                    let mut sstr_buf = [0u8; 8];
                    let text_ref: &str = if let Some((b, l)) = tv.as_small_str() {
                        sstr_buf[..l].copy_from_slice(&b[..l]);
                        unsafe { std::str::from_utf8_unchecked(&sstr_buf[..l]) }
                    } else if let Some(id) = tv.as_heap() {
                        match self.heap.get(id) {
                            Some(HeapObj::Str(s)) => s.as_str(),
                            _ => unreachable!(),
                        }
                    } else {
                        unreachable!()
                    };
                    let (matched, info_opt) = exec_match_scalar_borrowed(
                        &rx,
                        text_ref,
                        pos_info,
                        self.uses_match_vars,
                        &mut self.last_captures,
                        &mut self.last_match_pos,
                        &mut self.pos_map,
                        &mut self.bytes_capture_locs,
                        known_ascii,
                    );
                    if let Some(info) = info_opt {
                        self.apply_match_info_val(Some(tv), info);
                    }
                    if matched ^ negated {
                        Value::ONE
                    } else {
                        self.heap.alloc_str_val("")
                    }
                };
                if rx.flags.match_once {
                    let matched_hit = res.is_truthy(&self.heap) ^ negated;
                    if matched_hit {
                        let cur_pkg = self.frame_at(fidx).package;
                        let cur_ip = ip.saturating_sub(1);
                        self.match_once_fired.insert((cur_pkg, fid, cur_ip));
                    }
                }
                self.set_reg_owned(base, dst, res);
            }
            Op::MatchRegexDyn { dst, target, pat_reg, flags_str, negated, ctx } => {
                self.exec_match_regex_dyn_op(fidx, fid, ip, base, dst, target, pat_reg, flags_str, negated, ctx)?;
            }
            Op::SetPos { dst, target, pos_reg } => {
                let pv = self.reg_at(base + pos_reg as usize);
                let tv = self.reg_at(base + target as usize);
                if let Some(tid) = tv.as_heap() {
                    match self.heap.get(tid) {
                        Some(HeapObj::Array(_)) => {
                            return Err(self.err_at("Can't modify array dereference in match position"));
                        }
                        Some(HeapObj::Hash(_)) => {
                            return Err(self.err_at("Can't modify hash dereference in match position"));
                        }
                        _ => {}
                    }
                }
                let cur_ip = ip.saturating_sub(1);
                let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv);
                let eff_tv = self.deref_lvalue_elem(tv);
                if !pv.is_defined(&self.heap) {
                    self.pos_map.remove(&pkey);
                    self.set_reg_owned(base, dst, Value::UNDEF);
                } else {
                    let mut p = pv.to_i64(&self.heap);
                    let known_ascii = eff_tv.as_heap().and_then(|sid| self.heap.str_is_ascii(sid));
                    let s = eff_tv.to_perl_string(&self.heap, &self.interner);
                    let is_cap_key = matches!(pkey, PosKey::Elem(id, _, _) if id == GcId(u32::MAX));
                    let is_ref_val = eff_tv.as_heap().is_some_and(|id| {
                        matches!(self.heap.get(id), Some(HeapObj::Ref(_) | HeapObj::WeakRef(_, _)))
                    });
                    let sig = if is_cap_key { 0 } else { self.val_pos_sig(eff_tv) };
                    let (clamped_chars, bp) = if known_ascii == Some(true) {
                        let char_len = s.len() as i64;
                        if p < 0 { p += char_len; }
                        let c = p.clamp(0, char_len) as usize;
                        (c, c)
                    } else {
                        let char_len = if s.is_ascii() {
                            s.len() as i64
                        } else {
                            s.chars().count() as i64
                        };
                        if p < 0 { p += char_len; }
                        let c = p.clamp(0, char_len) as usize;
                        let b = if is_ref_val {
                            c
                        } else {
                            self.pos_map.char_to_byte_cached(pkey, sig, &s, known_ascii, c)
                        };
                        (c, b)
                    };
                    self.pos_map.insert(pkey, (bp, sig));
                    self.set_reg_owned(base, dst, Value::from_i48_unchecked(clamped_chars as i64));
                }
            }
            Op::GetPos { dst, target } => {
                let tv = self.reg_at(base + target as usize);
                let cur_ip = ip.saturating_sub(1);
                let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv);
                let eff_tv = self.deref_lvalue_elem(tv);
                let is_cap_key = matches!(pkey, PosKey::Elem(id, _, _) if id == GcId(u32::MAX));
                let is_ref_val = eff_tv.as_heap().is_some_and(|id| {
                    matches!(self.heap.get(id), Some(HeapObj::Ref(_) | HeapObj::WeakRef(_, _)))
                });
                let sig = if is_cap_key { 0 } else { self.val_pos_sig(eff_tv) };
                let out = match self.pos_map.get_copied(&pkey) {
                    Some((bp, saved_sig)) if saved_sig == sig => {
                        let known_ascii = eff_tv.as_heap().and_then(|sid| self.heap.str_is_ascii(sid));
                        if known_ascii == Some(true) || is_ref_val {
                            Value::from_i48_unchecked(bp as i64)
                        } else {
                            let s = eff_tv.to_perl_string(&self.heap, &self.interner);
                            let cp = self.pos_map.byte_to_char_cached(pkey, sig, &s, known_ascii, bp);
                            Value::from_i48_unchecked(cp as i64)
                        }
                    }
                    _ => Value::UNDEF,
                };
                self.set_reg_owned(base, dst, out);
            }
            Op::MakeQr { dst, rx_idx } => {
                let rx = self.get_or_compile_sub_regex(fid, rx_idx)?;
                let id = self.heap.alloc(HeapObj::Regex(rx));
                let regexp_sym = self.interner.intern("Regexp");
                if self.find_sub_in_pkg(regexp_sym, SymId::DESTROY).is_some()
                    || self.find_sub_in_pkg(SymId::UNIVERSAL, SymId::DESTROY).is_some()
                {
                    self.heap.set_blessed(id, Some(regexp_sym));
                }
                let rv = self.heap.alloc_ref(id);
                self.heap.release_id(id);
                self.set_reg_owned(base, dst, rv);
            }
            Op::MakeQrDyn { dst, pat_reg, flags_str } => {
                let rx = self.resolve_dyn_regex(fid, ip, base, pat_reg, flags_str)?;
                let id = self.heap.alloc(HeapObj::Regex(rx));
                let regexp_sym = self.interner.intern("Regexp");
                if self.find_sub_in_pkg(regexp_sym, SymId::DESTROY).is_some()
                    || self.find_sub_in_pkg(SymId::UNIVERSAL, SymId::DESTROY).is_some()
                {
                    self.heap.set_blessed(id, Some(regexp_sym));
                }
                let rv = self.heap.alloc_ref(id);
                self.heap.release_id(id);
                self.set_reg_owned(base, dst, rv);
            }
            Op::SubstRegex { dst, target_out, target, rx_idx, repl_reg, negated, non_destructive } => {
                self.exec_subst_regex_op(fidx, fid, ip, base, dst, target_out, target, rx_idx, repl_reg, negated, non_destructive)?;
            }
            Op::SubstRegexDyn { dst, target_out, target, pat_reg, flags_str, repl_reg, negated, non_destructive } => {
                self.exec_subst_dyn_op(fidx, fid, ip, base, dst, target_out, target, pat_reg, flags_str, repl_reg, negated, non_destructive)?;
            }
            Op::SubstRegexEval { dst, target_out, target, rx_idx, eval_sub_idx, negated, non_destructive } => {
                self.exec_subst_eval_op(fidx, fid, ip, base, dst, target_out, target, rx_idx, eval_sub_idx, negated, non_destructive)?;
            }
            Op::SubstRegexDynEval { dst, target_out, target, pat_reg, flags_str, eval_sub_idx, negated, non_destructive } => {
                self.exec_subst_dyn_eval_op(fidx, fid, ip, base, dst, target_out, target, pat_reg, flags_str, eval_sub_idx, negated, non_destructive)?;
            }
            Op::Translit { dst, target_out, target, search_str, replace_str, flags_str, negated, non_destructive } => {
                self.exec_translit_op(fidx, fid, ip, base, dst, target_out, target, search_str, replace_str, flags_str, negated, non_destructive);
            }
            Op::LoadCapture { dst, idx } => {
                let val = if idx >= 1 {
                    self.last_captures.load_val((idx - 1) as usize, &mut self.heap)
                } else {
                    Value::UNDEF
                };
                self.set_reg_owned(base, dst, val);
            }

            Op::Readline { dst, fh_reg, ctx } => {
                self.exec_readline_op(base, dst, fh_reg, ctx)?;
            }
            Op::Glob { dst, pat_str, ctx } => {
                self.exec_glob_op(fid, base, dst, pat_str, ctx)?;
            }
            Op::Qx { dst, cmd_reg, ctx } => {
                self.exec_qx_op(base, dst, cmd_reg, ctx)?;
            }
            Op::FileTest { dst, flag, operand } => {
                self.exec_file_test_op(base, dst, flag, operand);
            }
            Op::PushTry { catch_target, dst } => {
                self.exec_push_try_op(fidx, fid, ip, catch_target, dst);
            }
            Op::PopTry => {
                self.try_stack.pop();
                let empty = Value::from_small_str("").unwrap();
                self.heap.cell_set(self.eval_err_cell, empty);
            }
            Op::EvalString { dst, src, ctx, env_idx, is_bytes } => {
                self.exec_eval_string_op(fidx, fid, ip, base, dst, src, ctx, env_idx, is_bytes)?;
            }
            Op::SmartMatch { dst, topic, pat } => {
                let tv = self.reg_at(base + topic as usize);
                let pv = self.reg_at(base + pat as usize);
                let matched = self.eval_smartmatch(tv, pv)?;
                self.set_reg_owned(base, dst, if matched { Value::ONE } else { Value::FALSE });
            }
            Op::DoFile { dst, path_reg, ctx } => {
                self.exec_do_file_op(fidx, fid, ip, base, dst, path_reg, ctx)?;
            }
            Op::RequireModule { dst, spec_reg, is_bareword } => {
                self.exec_require_module_op(fidx, base, dst, spec_reg, is_bareword)?;
            }
            Op::UseModule { negated, mod_sym, has_args } => {
                self.exec_use_module_op(fidx, negated, mod_sym, has_args)?;
            }
            Op::ClearCaseBuf => self.case_buf.clear(),
            Op::PushCaseMode { mode } => {
                self.exec_push_case_mode_op(mode);
            }
            Op::PushCaseText { src } => {
                self.exec_push_case_text_op(base, src);
            }
            Op::ApplyCaseModes { dst, .. } => {
                self.exec_apply_case_modes_op(base, dst);
            }
            Op::SetPackage { pkg } => {
                self.frames[fidx].package = pkg;
                self.current_pkg = pkg;
            }
            Op::SetWarnings { mask } => {
                self.frames[fidx].warnings_mask = mask;
            }
            Op::SetNextCallLvalue => {
                self.next_call_lvalue = true;
            }
            Op::LoadLvalueCtx { dst } => {
                let lv = self.frames[fidx].expect_lvalue;
                self.set_reg_owned(base, dst, Value::from_bool(lv));
            }
            Op::PushElemRefs { src, is_hash } => {
                self.exec_push_elem_refs_op(base, src, is_hash);
            }
        }
        if self.has_sig_handlers && crate::platform::has_pending_signals() {
            self.dispatch_pending_signals()?;
        }
        Ok(())
    }

    fn get_or_compile_sub_regex(&mut self, fid: usize, rx_idx: u16) -> VmResult<Rc<CompiledRegex>> {
        if let Some(ref rx) = self.subs[fid].regexes[rx_idx as usize] {
            return Ok(Rc::clone(rx));
        }
        let (pat, flags_s) = self.subs[fid].regex_specs[rx_idx as usize].clone();
        let mut flags = RegexFlags::from_str(&flags_s);
        if !self.hint_snapshots.is_empty() {
            self.apply_frame_re_flags_hint(&mut flags);
        }
        let rx = Rc::new(CompiledRegex::compile_static(&pat, flags)?);
        if self.re_debug {
            self.emit_re_debug(&pat, flags, pat.contains("(??{"));
        }
        self.subs[fid].regexes[rx_idx as usize] = Some(Rc::clone(&rx));
        Ok(rx)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn apply_frame_re_flags_hint(&self, flags: &mut RegexFlags) {
        if let Some(re_flags) = self.current_frame_hint_str("re/flags") {
            let hf = RegexFlags::from_str(&re_flags);
            if hf.case_insensitive { flags.case_insensitive = true; }
            if hf.multiline { flags.multiline = true; }
            if hf.singleline { flags.singleline = true; }
            if hf.extended { flags.extended = true; }
            if hf.extended_xx { flags.extended_xx = true; }
            if hf.no_capture { flags.no_capture = true; }
            if hf.preserve_match { flags.preserve_match = true; }
            if hf.ascii_aa { flags.ascii_aa = true; }
        }
    }

    fn exec_match(
        &mut self,
        rx: &CompiledRegex,
        text: &str,
        negated: bool,
        ctx: Context,
        pos_info: Option<(PosKey, u64)>,
    ) -> Value {
        if rx.flags.global && ctx == Context::List {
            let matches = rx.find_all(text);
            self.list_buf.clear();
            let mut count = 0i64;
            for m in &matches {
                if !m.captures.is_empty() {
                    for c in &m.captures {
                        let v = match c {
                            Some((s, e)) => self.heap.alloc_str_val(&text[*s..*e]),
                            None => Value::UNDEF,
                        };
                        self.list_buf.push(v);
                        count += 1;
                    }
                } else {
                    let v = self.heap.alloc_str_val(&text[m.full_span.0..m.full_span.1]);
                    self.list_buf.push(v);
                    count += 1;
                }
            }
            if let Some(last) = matches.last() {
                self.record_match(text, last, rx.flags.preserve_match);
                if rx.flags.keep_pos {
                    if let Some((k, sig)) = pos_info {
                        self.pos_map.insert(k, (last.full_span.1, sig));
                    }
                    self.last_match_pos = last.full_span.1;
                } else if let Some((k, _)) = pos_info {
                    self.pos_map.remove(&k);
                }
            } else if !rx.flags.keep_pos {
                if let Some((k, _)) = pos_info {
                    self.pos_map.remove(&k);
                }
            }
            return Value::from_i48_unchecked(count);
        }

        let start = if rx.flags.global || (!self.pos_map.is_empty() && rx.pattern.contains("\\G")) {
            if let Some((k, sig)) = pos_info {
                match self.pos_map.get_copied(&k) {
                    Some((bp, saved_sig)) if saved_sig == sig => bp.min(text.len()),
                    _ => 0,
                }
            } else {
                self.last_match_pos.min(text.len())
            }
        } else {
            0
        };
        if let Some(m) = rx.find_from_ascii(text, start, None) {
            self.record_match(text, &m, rx.flags.preserve_match);
            if rx.flags.global {
                if let Some((k, sig)) = pos_info {
                    self.pos_map.insert(k, (m.full_span.1, sig));
                }
                self.last_match_pos = m.full_span.1;
            } else if !rx.flags.keep_pos {
                if let Some((k, _)) = pos_info {
                    self.pos_map.remove(&k);
                }
            }
            if ctx == Context::List {
                for old in self.list_buf.drain(..) {
                    self.heap.release(old);
                }
                if negated {
                    let v = self.heap.alloc_str_val("");
                    self.list_buf.push(v);
                    return Value::ONE;
                }
                if !m.captures.is_empty() {
                    for c in &m.captures {
                        let v = match c {
                            Some((s, e)) => self.heap.alloc_str_val(&text[*s..*e]),
                            None => Value::UNDEF,
                        };
                        self.list_buf.push(v);
                    }
                } else {
                    self.list_buf.push(Value::ONE);
                }
                return Value::from_i48_unchecked(self.list_buf.len() as i64);
            }
            if negated {
                self.heap.alloc_str_val("")
            } else {
                Value::ONE
            }
        } else {
            if rx.flags.global && !rx.flags.keep_pos {
                if let Some((k, _)) = pos_info {
                    self.pos_map.remove(&k);
                }
                self.last_match_pos = 0;
            }
            if ctx == Context::List {
                for old in self.list_buf.drain(..) {
                    self.heap.release(old);
                }
                if negated {
                    self.list_buf.push(Value::ONE);
                    return Value::ONE;
                }
            }
            if negated {
                Value::ONE
            } else {
                self.heap.alloc_str_val("")
            }
        }
    }

    #[cold]
    #[inline(never)]
    pub fn check_taint_op(&mut self, what: &str) -> VmResult<()> {
        if self.taint_mode > 0 {
            return Err(format!(
                "Insecure {} while running with -T switch at {} line {}.\n",
                what,
                self.current_file(),
                self.current_line()
            ));
        } else if self.taint_mode < 0 {
            let suppressed = self
                .frames
                .last()
                .map(|f| (f.warnings_mask & warn_flags::TAINT_OFF) != 0)
                .unwrap_or(false);
            if !suppressed {
                let msg = format!(
                    "Insecure {} while running with -t switch at {} line {}.\n",
                    what,
                    self.current_file(),
                    self.current_line()
                );
                self.emit_runtime_warning(msg)?;
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    pub fn emit_runtime_warning(&mut self, msg: String) -> VmResult<()> {
        if self.has_sig_handlers && !self.in_warn_handler {
            let warn_cb = self.resolve_sig_handler_by_name("__WARN__");
            if let Some(cb) = warn_cb {
                let mv = self.heap.alloc_str(msg);
                self.heap.retain(cb);
                self.in_warn_handler = true;
                let cr = self.call_value(cb, vec![mv], Context::Void);
                self.in_warn_handler = false;
                self.heap.release(cb);
                let rv = cr?;
                self.heap.release(rv);
                return Ok(());
            }
        }
        self.write_stderr(msg.as_bytes())?;
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn emit_uninit_concat_warning_ctx(
        &mut self,
        fidx: usize,
        fid: usize,
        ip: usize,
        base: usize,
        undef_reg: Option<Reg>,
    ) -> VmResult<()> {
        let warn_on = (self.frame_at(fidx).warnings_mask & warn_flags::UNINITIALIZED) != 0
            || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        if !warn_on {
            return Ok(());
        }
        let mut elem_desc: Option<String> = None;
        if let Some(ur) = undef_reg {
            let ops = &self.subs[fid].ops;
            let start_scan = ip.saturating_sub(4);
            for k in (start_scan..ip.min(ops.len())).rev() {
                if let Op::IndexGet { dst, target, key, is_hash: true } = ops[k] {
                    if dst == ur {
                        let vname = self.subs[fid]
                            .local_var_names
                            .as_deref()
                            .and_then(|v| v.iter().rev().find(|(r, _)| *r == target))
                            .map(|(_, n)| n.as_str())
                            .unwrap_or("h");
                        let kv = self.reg_at(base + key as usize);
                        let ks = kv.to_perl_string(&self.heap, &self.interner);
                        elem_desc = Some(format!("${}{{\"{}\"}} ", vname, ks));
                        break;
                    }
                }
            }
        }
        let msg = format!(
            "Use of uninitialized value {}in concatenation (.) or string at {} line {}.\n",
            elem_desc.as_deref().unwrap_or(""),
            self.current_file(),
            self.current_line()
        );
        self.emit_runtime_warning(msg)
    }

    #[cold]
    #[inline(never)]
    fn emit_uninit_op_warning(&mut self, fidx: usize, op_desc: &str) -> VmResult<()> {
        let warn_on = (self.frame_at(fidx).warnings_mask & warn_flags::UNINITIALIZED) != 0
            || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        if !warn_on {
            return Ok(());
        }
        let msg = format!(
            "Use of uninitialized value in {} at {} line {}.\n",
            op_desc,
            self.current_file(),
            self.current_line()
        );
        self.emit_runtime_warning(msg)
    }

    #[cold]
    #[inline(never)]
    fn emit_uninit_add_warning(&mut self, fidx: usize) -> VmResult<()> {
        let warn_on = (self.frame_at(fidx).warnings_mask & warn_flags::UNINITIALIZED) != 0
            || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        if !warn_on {
            return Ok(());
        }
        let msg = self.err_at("Use of uninitialized value in addition (+)");
        self.emit_runtime_warning(msg)
    }

    #[cold]
    #[inline(never)]
    fn emit_non_numeric_warning(&mut self, fidx: usize, val: Value, op_desc: &str) -> VmResult<()> {
        let warn_on = (self.frame_at(fidx).warnings_mask & warn_flags::NUMERIC) != 0
            || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        if !warn_on {
            return Ok(());
        }
        let s = val.to_perl_string(&self.heap, &self.interner).into_owned();
        if s.trim().eq_ignore_ascii_case("0 but true") {
            return Ok(());
        }
        let msg = format!(
            "Argument \"{}\" isn't numeric in {} at {} line {}.\n",
            s,
            op_desc,
            self.current_file(),
            self.current_line()
        );
        self.emit_runtime_warning(msg)
    }

    #[cold]
    #[inline(never)]
    fn invoke_die_hook_for_err(&mut self, msg: &str) {
        if let Some(die_cb) = self.resolve_sig_handler_by_name("__DIE__") {
            let arg_val = self.heap.alloc_str(msg.to_owned());
            self.heap.retain(die_cb);
            self.in_die_handler = true;
            let cr = self.call_value(die_cb, vec![arg_val], Context::Void);
            self.in_die_handler = false;
            self.heap.release(die_cb);
            if let Ok(rv) = cr {
                self.heap.release(rv);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn format_missing_method_err(&self, lookup_pkg: SymId, eff_method: SymId) -> String {
        let pkg_s = self.interner.resolve(lookup_pkg);
        let meth_s = self.interner.resolve(eff_method);
        let exists = lookup_pkg == SymId::MAIN
            || lookup_pkg == SymId::UNIVERSAL
            || self.stashes.keys().any(|&(p, _)| p == lookup_pkg)
            || self.heap.has_blessed_pkg(lookup_pkg);
        let mut msg = String::with_capacity(meth_s.len() + pkg_s.len() * 2 + 96);
        msg.push_str("Can't locate object method \"");
        msg.push_str(meth_s);
        msg.push_str("\" via package \"");
        msg.push_str(pkg_s);
        msg.push('"');
        if !exists {
            msg.push_str(" (perhaps you forgot to load \"");
            msg.push_str(pkg_s);
            msg.push_str("\"?)");
        }
        self.err_at(&msg)
    }

    #[cold]
    #[inline(never)]
    fn emit_uninit_concat_warning(&mut self, fidx: usize) -> VmResult<()> {
        let warn_on = (self.frame_at(fidx).warnings_mask & warn_flags::UNINITIALIZED) != 0
            || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        if !warn_on {
            return Ok(());
        }
        let msg = self.err_at("Use of uninitialized value in concatenation (.) or string");
        self.emit_runtime_warning(msg)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn neg_bigint_cold(&mut self, bi: i128) -> Value {
        let neg = bi.wrapping_neg();
        if neg < i64::MIN as i128 || neg > u64::MAX as i128 {
            Value::from_f64(-(bi as f64))
        } else {
            Value::from_i128(neg, &mut self.heap)
        }
    }

    #[cold]
    #[inline(never)]
    fn apply_named_captures(&mut self, named: &[(String, Option<String>)]) {
        if named.is_empty() {
            return;
        }
        let plus_hid = self.get_global_hash(SymId::MAIN, SymId::PLUS);
        let minus_hid = self.get_global_hash(SymId::MAIN, SymId::MINUS);
        let mut old_plus = Vec::new();
        if let Some(HeapObj::Hash(hm)) = self.heap.get_mut(plus_hid) {
            let prev = std::mem::replace(hm, PerlHash::new());
            old_plus = prev.into_values_vec();
        }
        let mut old_minus = Vec::new();
        if let Some(HeapObj::Hash(hm)) = self.heap.get_mut(minus_hid) {
            let prev = std::mem::replace(hm, PerlHash::new());
            old_minus = prev.into_values_vec();
        }
        for v in old_plus { self.heap.release(v); }
        for v in old_minus { self.heap.release(v); }
        let mut grouped: Vec<(String, Vec<Value>)> = Vec::new();
        for (name, val_opt) in named {
            let v = match val_opt {
                Some(val_s) => self.heap.alloc_str_val(val_s),
                None => Value::UNDEF,
            };
            if let Some((_, list)) = grouped.iter_mut().find(|(n, _)| n == name) {
                list.push(v);
            } else {
                grouped.push((name.clone(), vec![v]));
            }
        }
        for (name, vals) in grouped {
            if let Some(&first_defined) = vals.iter().find(|v| !v.is_undef()) {
                self.heap.retain(first_defined);
                if let Some(HeapObj::Hash(hm)) = self.heap.get_mut(plus_hid) {
                    if let Some(prev) = hm.insert(name.clone(), first_defined) {
                        self.heap.release(prev);
                    }
                } else {
                    self.heap.release(first_defined);
                }
            }
            let aref = self.heap.alloc_array_ref(vals);
            if let Some(HeapObj::Hash(hm)) = self.heap.get_mut(minus_hid) {
                if let Some(prev) = hm.insert(name, aref) {
                    self.heap.release(prev);
                }
            } else {
                self.heap.release(aref);
            }
        }
    }

    fn set_match_offset_arrays(
        &mut self,
        starts: &[Option<i64>],
        ends: &[Option<i64>],
    ) {
        let minus_sym = self.interner.intern("-");
        let plus_sym = self.interner.intern("+");
        let minus_id = self.get_global_array(SymId::MAIN, minus_sym);
        let plus_id = self.get_global_array(SymId::MAIN, plus_sym);
        let mut s_vals = Vec::with_capacity(starts.len());
        for &o in starts {
            s_vals.push(match o {
                Some(n) => Value::from_i64(n, &mut self.heap),
                None => Value::UNDEF,
            });
        }
        let mut e_vals = Vec::with_capacity(ends.len());
        for &o in ends {
            e_vals.push(match o {
                Some(n) => Value::from_i64(n, &mut self.heap),
                None => Value::UNDEF,
            });
        }
        if let Some(HeapObj::Array(a)) = self.heap.get_mut(minus_id) {
            let old = std::mem::replace(a, s_vals);
            for v in old {
                self.heap.release(v);
            }
        }
        if let Some(HeapObj::Array(a)) = self.heap.get_mut(plus_id) {
            let old = std::mem::replace(a, e_vals);
            for v in old {
                self.heap.release(v);
            }
        }
    }

    fn clear_pending_match_vars(&mut self) {
        if let Some(pm) = self.pending_match_vars.take() {
            if pm.text_val.is_heap() {
                self.heap.release(pm.text_val);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn flush_pending_match_vars(&mut self) {
        let Some(pm) = self.pending_match_vars.take() else {
            return;
        };
        let text = pm.text_val.to_perl_string(&self.heap, &self.interner).into_owned();
        if pm.text_val.is_heap() {
            self.heap.release(pm.text_val);
        }
        let (s, e) = pm.full_span;
        let s = s.min(text.len());
        let e = e.min(text.len()).max(s);
        self.last_prematch = text[..s].to_owned();
        self.last_match = text[s..e].to_owned();
        self.last_postmatch = text[e..].to_owned();
        let amp = self.heap.alloc_str(self.last_match.clone());
        self.set_global_scalar(SymId::MAIN, SymId::AMP, amp);
        self.heap.release(amp);
        let pre_v = self.heap.alloc_str(self.last_prematch.clone());
        self.set_global_scalar(SymId::MAIN, SymId::PREMATCH, pre_v);
        self.heap.release(pre_v);
        let post_v = self.heap.alloc_str(self.last_postmatch.clone());
        self.set_global_scalar(SymId::MAIN, SymId::POSTMATCH, post_v);
        self.heap.release(post_v);
        let pre_s = self.last_prematch.clone();
        let m_s = self.last_match.clone();
        let post_s = self.last_postmatch.clone();
        self.set_caret_match_vars(pm.preserve_match, &pre_s, &m_s, &post_s);
        let (starts, ends) = spans_to_char_offsets(&text, (s, e), &pm.cap_spans);
        self.set_match_offset_arrays(&starts, &ends);
    }

    #[cold]
    #[inline(never)]
    fn set_caret_match_vars(&mut self, preserve: bool, pre: &str, m: &str, post: &str) {
        if !preserve && !self.last_preserve_match {
            return;
        }
        self.last_preserve_match = preserve;
        let pre_sym = self.interner.intern("^PREMATCH");
        let m_sym = self.interner.intern("^MATCH");
        let post_sym = self.interner.intern("^POSTMATCH");
        if preserve {
            let pv = self.heap.alloc_str(pre.to_owned());
            self.set_global_scalar(SymId::MAIN, pre_sym, pv);
            self.heap.release(pv);
            let mv = self.heap.alloc_str(m.to_owned());
            self.set_global_scalar(SymId::MAIN, m_sym, mv);
            self.heap.release(mv);
            let qv = self.heap.alloc_str(post.to_owned());
            self.set_global_scalar(SymId::MAIN, post_sym, qv);
            self.heap.release(qv);
        } else {
            self.set_global_scalar(SymId::MAIN, pre_sym, Value::UNDEF);
            self.set_global_scalar(SymId::MAIN, m_sym, Value::UNDEF);
            self.set_global_scalar(SymId::MAIN, post_sym, Value::UNDEF);
        }
    }

    #[cold]
    #[inline(never)]
    fn save_match_state_for_scope(&mut self) {
        let depth = self.local_marks.len();
        if depth == 0 || self.match_saved_depth >= depth {
            return;
        }
        if self.pending_match_vars.is_some() {
            self.flush_pending_match_vars();
        }
        let saved_mark_depth = self.match_saved_depth;
        self.match_saved_depth = depth;
        let (starts, ends) = if self.uses_match_vars {
            let minus_sym = self.interner.intern("-");
            let plus_sym = self.interner.intern("+");
            let read_off_arr = |vm: &Vm, sym: SymId| -> Vec<Option<i64>> {
                vm.get_global_array_opt(SymId::MAIN, sym)
                    .and_then(|aid| match vm.heap.get(aid) {
                        Some(HeapObj::Array(a)) => Some(
                            a.iter()
                                .map(|v| {
                                    if v.is_defined(&vm.heap) {
                                        Some(v.to_i64(&vm.heap))
                                    } else {
                                        None
                                    }
                                })
                                .collect(),
                        ),
                        _ => None,
                    })
                    .unwrap_or_default()
            };
            (read_off_arr(self, minus_sym), read_off_arr(self, plus_sym))
        } else {
            (Vec::new(), Vec::new())
        };
        self.local_undo.push(LocalUndo::MatchState {
            captures: self.last_captures.clone(),
            prematch: self.last_prematch.clone(),
            match_str: self.last_match.clone(),
            postmatch: self.last_postmatch.clone(),
            preserve_match: self.last_preserve_match,
            starts,
            ends,
            saved_mark_depth,
        });
    }

    #[cold]
    #[inline(never)]
    fn strip_alt_marker_captures(&mut self, mask: u64) -> i64 {
        if self.pending_match_vars.is_some() {
            self.flush_pending_match_vars();
        }
        let n = self.last_captures.len;
        let mut winning_branch: i64 = -1;
        let mut branch_idx: i64 = 0;
        let mut kept: Vec<CaptureSlot> = Vec::with_capacity(n);
        for i in 0..n {
            let is_marker = i < 64 && ((mask >> i) & 1) != 0;
            if is_marker {
                if winning_branch < 0 && self.last_captures.slots[i].valid {
                    winning_branch = branch_idx;
                }
                branch_idx += 1;
            } else {
                kept.push(self.last_captures.slots[i].clone());
            }
        }
        let new_len = kept.len();
        self.last_captures.set_len(new_len);
        for (i, slot) in kept.into_iter().enumerate() {
            self.last_captures.slots[i] = slot;
        }
        if self.uses_match_vars {
            if let Some(lp) = self.last_captures.last_valid_val(&mut self.heap) {
                self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, lp);
                self.heap.release(lp);
            } else {
                self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, Value::UNDEF);
            }
            let minus_sym = self.interner.intern("-");
            let plus_sym = self.interner.intern("+");
            let filter_off = |vm: &mut Vm, sym: SymId| {
                if let Some(aid) = vm.get_global_array_opt(SymId::MAIN, sym) {
                    let filtered: Vec<Value> = match vm.heap.get(aid) {
                        Some(HeapObj::Array(a)) => a
                            .iter()
                            .enumerate()
                            .filter_map(|(idx, &v)| {
                                if idx == 0 {
                                    Some(v)
                                } else {
                                    let cap_i = idx - 1;
                                    let is_marker = cap_i < 64 && ((mask >> cap_i) & 1) != 0;
                                    if is_marker { None } else { Some(v) }
                                }
                            })
                            .collect(),
                        _ => return,
                    };
                    for &v in &filtered {
                        vm.heap.retain(v);
                    }
                    if let Some(HeapObj::Array(a)) = vm.heap.get_mut(aid) {
                        let old = std::mem::replace(a, filtered);
                        for ov in old {
                            vm.heap.release(ov);
                        }
                    }
                }
            };
            filter_off(self, minus_sym);
            filter_off(self, plus_sym);
        }
        winning_branch
    }

    fn apply_match_info(&mut self, info: MatchInfo) {
        self.apply_match_info_val(None, info);
    }

    fn apply_match_info_val(&mut self, text_val: Option<Value>, info: MatchInfo) {
        if !self.local_marks.is_empty() {
            self.save_match_state_for_scope();
        }
        if let (Some(tv), Some((full_span, cap_spans))) = (text_val, info.lazy_span) {
            self.clear_pending_match_vars();
            if tv.is_heap() {
                self.heap.retain(tv);
            }
            self.pending_match_vars = Some(PendingMatchVars {
                text_val: tv,
                full_span,
                cap_spans,
                preserve_match: info.preserve_match,
            });
        } else {
            if let Some((pre, m_str, post)) = info.amp_vars {
                self.clear_pending_match_vars();
                self.last_prematch = pre;
                self.last_match = m_str;
                self.last_postmatch = post;
                let amp = self.heap.alloc_str(self.last_match.clone());
                self.set_global_scalar(SymId::MAIN, SymId::AMP, amp);
                self.heap.release(amp);
                let pre_v = self.heap.alloc_str(self.last_prematch.clone());
                self.set_global_scalar(SymId::MAIN, SymId::PREMATCH, pre_v);
                self.heap.release(pre_v);
                let post_v = self.heap.alloc_str(self.last_postmatch.clone());
                self.set_global_scalar(SymId::MAIN, SymId::POSTMATCH, post_v);
                self.heap.release(post_v);
                let pre_s = self.last_prematch.clone();
                let m_s = self.last_match.clone();
                let post_s = self.last_postmatch.clone();
                self.set_caret_match_vars(info.preserve_match, &pre_s, &m_s, &post_s);
            }
            if let Some((ref starts, ref ends)) = info.offsets {
                self.set_match_offset_arrays(starts, ends);
            }
        }
        if self.uses_match_vars {
            if let Some(lp) = self.last_captures.last_valid_val(&mut self.heap) {
                self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, lp);
                self.heap.release(lp);
            } else {
                self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, Value::UNDEF);
            }
        }
        if !info.named.is_empty() {
            self.apply_named_captures(&info.named);
        }
    }

    fn record_match(&mut self, text: &str, m: &crate::regex_engine::MatchResult, preserve_match: bool) {
        self.pos_map.capture_gen = self.pos_map.capture_gen.wrapping_add(1);
        if !self.local_marks.is_empty() {
            self.save_match_state_for_scope();
        }
        self.clear_pending_match_vars();
        if self.uses_match_vars {
            self.last_prematch = text[..m.full_span.0].to_owned();
            self.last_match = text[m.full_span.0..m.full_span.1].to_owned();
            self.last_postmatch = text[m.full_span.1..].to_owned();

            let amp = self.heap.alloc_str(self.last_match.clone());
            self.set_global_scalar(SymId::MAIN, SymId::AMP, amp);
            self.heap.release(amp);
            let pre = self.heap.alloc_str(self.last_prematch.clone());
            self.set_global_scalar(SymId::MAIN, SymId::PREMATCH, pre);
            self.heap.release(pre);
            let post = self.heap.alloc_str(self.last_postmatch.clone());
            self.set_global_scalar(SymId::MAIN, SymId::POSTMATCH, post);
            self.heap.release(post);
            let pre_s = self.last_prematch.clone();
            let m_s = self.last_match.clone();
            let post_s = self.last_postmatch.clone();
            self.set_caret_match_vars(preserve_match, &pre_s, &m_s, &post_s);

            let (starts, ends) = spans_to_char_offsets(text, m.full_span, &m.captures);
            self.set_match_offset_arrays(&starts, &ends);
        } else {
            self.last_preserve_match = preserve_match;
        }
        if !m.captures.is_empty() {
            let nc = m.captures.len();
            self.last_captures.set_len(nc);
            for (i, c) in m.captures.iter().enumerate() {
                self.last_captures.set(i, c.map(|(s, e)| &text[s..e]));
            }
            if self.uses_match_vars {
                if let Some(lp) = self.last_captures.last_valid_val(&mut self.heap) {
                    self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, lp);
                    self.heap.release(lp);
                } else {
                    self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, Value::UNDEF);
                }
            }
        } else {
            if self.uses_match_vars {
                self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, Value::UNDEF);
            }
            self.last_captures.clear();
        }
        if !m.named.is_empty() {
            self.apply_named_captures(&m.named);
        }
    }

    fn exec_subst(&mut self, rx: &CompiledRegex, text: &str, repl: &str) -> (String, usize) {
        // Fast O(N) path for global literal replacements on the linear-time DFA engine.
        if rx.flags.global && !repl.contains('$') && !repl.contains('\\') {
            if let crate::regex_engine::RegexBackend::Literal(finder) = &rx.backend {
                let mut out = String::with_capacity(text.len());
                let mut pos = 0usize;
                let mut count = 0usize;
                let mut last_span: Option<(usize, usize)> = None;
                let nlen = finder.needle().len();
                while let Some(rel) = finder.find(&text.as_bytes()[pos..]) {
                    let s = pos + rel;
                    out.push_str(&text[pos..s]);
                    out.push_str(repl);
                    pos = s + nlen;
                    count += 1;
                    last_span = Some((s, pos));
                }
                if pos < text.len() {
                    out.push_str(&text[pos..]);
                }
                if let Some((s, e)) = last_span {
                    let m = crate::regex_engine::MatchResult {
                        full_span: (s, e),
                        captures: Vec::new(),
                        named: Vec::new(),
                    };
                    self.record_match(text, &m, rx.flags.preserve_match);
                }
                return (out, count);
            }
            if let crate::regex_engine::RegexBackend::BytesFast { re, .. } = &rx.backend {
                if text.is_ascii() {
                    let mut out = String::with_capacity(text.len());
                    let mut pos = 0usize;
                    let mut count = 0usize;
                    let mut last_span: Option<(usize, usize)> = None;
                    for m in re.find_iter(text.as_bytes()) {
                        out.push_str(&text[pos..m.start()]);
                        out.push_str(repl);
                        pos = m.end();
                        count += 1;
                        last_span = Some((m.start(), m.end()));
                    }
                    if pos < text.len() {
                        out.push_str(&text[pos..]);
                    }
                    if let Some((s, e)) = last_span {
                        if let Some(m) = rx.find_from(text, s) {
                            self.record_match(text, &m, rx.flags.preserve_match);
                        } else {
                            let m = crate::regex_engine::MatchResult {
                                full_span: (s, e),
                                captures: Vec::new(),
                                named: Vec::new(),
                            };
                            self.record_match(text, &m, rx.flags.preserve_match);
                        }
                    }
                    return (out, count);
                }
            }
            let fast_re: Option<&regex::Regex> = match &rx.backend {
                crate::regex_engine::RegexBackend::Fast(re) => Some(re),
                crate::regex_engine::RegexBackend::AsciiFast { .. } if text.is_ascii() => {
                    rx.get_or_upgrade_ascii_re(text.len())
                }
                _ => None,
            };
            if let Some(re) = fast_re {
                let mut out = String::with_capacity(text.len());
                let mut pos = 0usize;
                let mut count = 0usize;
                let mut last_span: Option<(usize, usize)> = None;
                for m in re.find_iter(text) {
                    out.push_str(&text[pos..m.start()]);
                    out.push_str(repl);
                    pos = m.end();
                    count += 1;
                    last_span = Some((m.start(), m.end()));
                }
                if pos < text.len() {
                    out.push_str(&text[pos..]);
                }
                if let Some((s, e)) = last_span {
                    if let Some(m) = rx.find_from(text, s) {
                        self.record_match(text, &m, rx.flags.preserve_match);
                    } else {
                        let m = crate::regex_engine::MatchResult {
                            full_span: (s, e),
                            captures: Vec::new(),
                            named: Vec::new(),
                        };
                        self.record_match(text, &m, rx.flags.preserve_match);
                    }
                }
                return (out, count);
            }
        }

        let mut out = String::with_capacity(text.len());
        let mut pos = 0usize;
        let mut count = 0usize;
        let mut last_m: Option<crate::regex_engine::MatchResult> = None;

        loop {
            let Some(m) = rx.find_from(text, pos) else {
                break;
            };
            out.push_str(&text[pos..m.full_span.0]);
            // Expand `$1`, `$2`, `${1}`, `$&` inside replacement string
            let expanded = expand_subst_repl(repl, text, &m);
            out.push_str(&expanded);
            count += 1;

            let end = m.full_span.1;
            let start = m.full_span.0;
            last_m = Some(m);

            if end == start {
                if end >= text.len() {
                    pos = text.len();
                    break;
                }
                let ch = text[end..].chars().next().unwrap();
                out.push(ch);
                pos = end + ch.len_utf8();
            } else {
                pos = end;
            }
            if !rx.flags.global {
                break;
            }
        }
        if pos < text.len() {
            out.push_str(&text[pos..]);
        }
        if let Some(m) = last_m {
            self.record_match(text, &m, rx.flags.preserve_match);
        }
        (out, count)
    }

    #[cold]
    #[inline(never)]
    fn exec_subst_eval(
        &mut self,
        rx: &CompiledRegex,
        text: &str,
        eval_fid: u32,
        upvals: &[GcId],
        pos_ctx: Option<(PosKey, u64)>,
    ) -> VmResult<(String, usize)> {
        let mut out = String::with_capacity(text.len());
        let mut pos = 0usize;
        let mut count = 0usize;

        loop {
            let Some(m) = rx.find_from(text, pos) else {
                break;
            };
            self.record_match(text, &m, rx.flags.preserve_match);
            if rx.flags.global {
                if let Some((pkey, sig)) = pos_ctx {
                    self.pos_map.insert(pkey, (m.full_span.0, sig));
                }
            }
            out.push_str(&text[pos..m.full_span.0]);
            for &u in upvals {
                self.heap.retain_id(u);
            }
            let val = self.exec_func(eval_fid, Vec::new(), upvals.to_vec(), Context::Scalar)?;
            out.push_str(&val.to_perl_string(&self.heap, &self.interner));
            self.heap.release(val);
            count += 1;

            if m.full_span.1 == m.full_span.0 {
                if m.full_span.1 >= text.len() {
                    pos = text.len();
                    break;
                }
                let ch = text[m.full_span.1..].chars().next().unwrap();
                out.push(ch);
                pos = m.full_span.1 + ch.len_utf8();
            } else {
                pos = m.full_span.1;
            }
            if !rx.flags.global {
                break;
            }
        }
        if pos < text.len() {
            out.push_str(&text[pos..]);
        }
        Ok((out, count))
    }

    #[inline(never)]
    fn exec_kv_slice_to_list_op(&mut self, base: usize, target: Reg, is_hash: bool) -> VmResult<()> {
        let tv = self.reg_at(base + target as usize);
        let indices = std::mem::take(&mut self.list_buf);
        let ov_opt = self.resolve_overload_container(tv, is_hash)?;
        let tgt = ov_opt.unwrap_or(tv);
        let raw_tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let tid = if is_hash {
            self.resolve_sym_hash_target(tgt, raw_tid)?
        } else {
            self.resolve_sym_array_target(tgt, raw_tid)?
        };
        if let Some(id) = tid {
            if is_hash {
                self.refresh_errno_hash_if_needed(id);
            }
            for idx_v in indices {
                if is_hash {
                    let val = if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                        match self.call_tied_container_method(tie_obj, SymId::FETCH, &[idx_v], Context::Scalar) {
                            Some(res) => res?,
                            None => Value::UNDEF,
                        }
                    } else {
                        let v = if idx_v.is_small_str() {
                            match self.heap.get(id) {
                                Some(HeapObj::Hash(m)) => m.get_by_val(idx_v, "").unwrap_or(Value::UNDEF),
                                _ => Value::UNDEF,
                            }
                        } else {
                            let k = idx_v.to_perl_string(&self.heap, &self.interner);
                            match self.heap.get(id) {
                                Some(HeapObj::Hash(m)) => m.get_str(&k).unwrap_or(Value::UNDEF),
                                _ => Value::UNDEF,
                            }
                        };
                        self.heap.retain(v);
                        v
                    };
                    self.list_buf.push(idx_v);
                    self.list_buf.push(val);
                } else {
                    let raw_idx = idx_v.to_i64(&self.heap);
                    let key_v = Value::from_i64(raw_idx, &mut self.heap);
                    self.heap.release(idx_v);
                    let val = if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                        let mut idx = raw_idx;
                        if idx < 0 {
                            if let Some(res) = self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                                let rv = res?;
                                idx += rv.to_i64(&self.heap);
                                self.heap.release(rv);
                            }
                        }
                        if idx >= 0 {
                            let iv = Value::from_i64(idx, &mut self.heap);
                            let v = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[iv], Context::Scalar) {
                                Some(res) => res?,
                                None => Value::UNDEF,
                            };
                            self.heap.release(iv);
                            v
                        } else {
                            Value::UNDEF
                        }
                    } else {
                        let mut idx = raw_idx;
                        let v = match self.heap.get(id) {
                            Some(HeapObj::Array(a)) => {
                                if idx < 0 { idx += a.len() as i64; }
                                if idx >= 0 { a.get(idx as usize).copied().unwrap_or(Value::UNDEF) } else { Value::UNDEF }
                            }
                            _ => Value::UNDEF,
                        };
                        self.heap.retain(v);
                        v
                    };
                    self.list_buf.push(key_v);
                    self.list_buf.push(val);
                }
            }
        } else {
            for idx_v in indices { self.heap.release(idx_v); }
        }
        if let Some(ov) = ov_opt { self.heap.release(ov); }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_slice_assign_op(
        &mut self,
        base: usize,
        dst: Reg,
        target: Reg,
        keys_arr: Reg,
        is_hash: bool,
        ctx: Context,
    ) -> VmResult<()> {
        let mut tv = self.reg_at(base + target as usize);
        let keys_v = self.reg_at(base + keys_arr as usize);
        let rhs_vals = std::mem::take(&mut self.list_buf);
        let keys: Vec<Value> = keys_v
            .as_heap()
            .and_then(|kid| match self.heap.get(kid) {
                Some(HeapObj::Array(a)) => Some(a.clone()),
                _ => None,
            })
            .unwrap_or_default();
        if tv.is_undef() {
            let rv = if is_hash {
                self.heap.alloc_hash_ref(PerlHash::new())
            } else {
                let v = self.heap.take_scratch_vec();
                self.heap.alloc_array_ref(v)
            };
            self.set_reg_owned(base, target, rv);
            tv = rv;
        }
        let ov_opt = self.resolve_overload_container(tv, is_hash)?;
        let tgt = ov_opt.unwrap_or(tv);
        let raw_tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let tid = if is_hash {
            self.resolve_sym_hash_target(tgt, raw_tid)?
        } else {
            self.resolve_sym_array_target(tgt, raw_tid)?
        };
        let mut out_vals = if ctx == Context::List { Vec::with_capacity(keys.len()) } else { Vec::new() };
        if let Some(id) = tid {
            for (i, &kv) in keys.iter().enumerate() {
                let vv = rhs_vals.get(i).copied().unwrap_or(Value::UNDEF);
                if ctx == Context::List {
                    self.heap.retain(vv);
                    out_vals.push(vv);
                }
                if is_hash {
                    if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[kv, vv], Context::Void) {
                            let r = res?;
                            self.heap.release(r);
                        }
                        continue;
                    }
                    if !matches!(self.heap.get(id), Some(HeapObj::Hash(_))) {
                        for rv in rhs_vals {
                            self.heap.release(rv);
                        }
                        for ov in out_vals {
                            self.heap.release(ov);
                        }
                        if let Some(ov) = ov_opt {
                            self.heap.release(ov);
                        }
                        return Err(self.err_at("Not a HASH reference"));
                    }
                    let k = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                    if id == self.sig_hash_id {
                        self.sync_sig_entry(&k, vv)?;
                    }
                    self.heap.retain(vv);
                    let old = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                        m.insert(k, vv)
                    } else {
                        self.heap.release(vv);
                        None
                    };
                    if let Some(ov) = old {
                        self.heap.release(ov);
                    }
                } else {
                    if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&id) {
                        self.isa_epoch += 1;
                    }
                    let mut idx = kv.to_i64(&self.heap);
                    if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                        if idx < 0 {
                            if let Some(res) = self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                                let rv = res?;
                                idx += rv.to_i64(&self.heap);
                                self.heap.release(rv);
                            }
                        }
                        if idx >= 0 {
                            let iv = Value::from_i64(idx, &mut self.heap);
                            if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[iv, vv], Context::Void) {
                                let r = res?;
                                self.heap.release(r);
                            }
                            self.heap.release(iv);
                        }
                        continue;
                    }
                    self.heap.retain(vv);
                    let old = if let Some(HeapObj::Array(arr)) = self.heap.get_mut(id) {
                        if idx < 0 { idx += arr.len() as i64; }
                        if idx >= 0 {
                            let u = idx as usize;
                            if u >= arr.len() {
                                arr.resize(u + 1, Value::UNDEF);
                            }
                            let prev = arr[u];
                            arr[u] = vv;
                            Some(prev)
                        } else {
                            self.heap.release(vv);
                            None
                        }
                    } else {
                        self.heap.release(vv);
                        None
                    };
                    if let Some(ov) = old {
                        self.heap.release(ov);
                    }
                }
            }
        }
        let rhs_len = rhs_vals.len() as i64;
        for v in rhs_vals {
            self.heap.release(v);
        }
        if let Some(ov) = ov_opt { self.heap.release(ov); }
        if ctx == Context::List {
            self.list_buf = out_vals;
            self.set_reg_owned(base, dst, Value::from_i48_unchecked(keys.len() as i64));
        } else {
            self.set_reg_owned(base, dst, Value::from_i48_unchecked(rhs_len));
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_slice_delete_op(
        &mut self,
        base: usize,
        dst: Reg,
        target: Reg,
        is_hash: bool,
        is_kv: bool,
        ctx: Context,
    ) -> VmResult<()> {
        let tv = self.reg_at(base + target as usize);
        let indices = std::mem::take(&mut self.list_buf);
        let ov_opt = self.resolve_overload_container(tv, is_hash)?;
        let tgt = ov_opt.unwrap_or(tv);
        let raw_tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let tid = if is_hash {
            self.resolve_sym_hash_target(tgt, raw_tid)?
        } else {
            self.resolve_sym_array_target(tgt, raw_tid)?
        };
        let mut out_vals = Vec::with_capacity(indices.len() * if is_kv { 2 } else { 1 });
        if let Some(id) = tid {
            if is_hash && self.is_named_capture_hash(id) {
                for idx_v in indices {
                    self.heap.release(idx_v);
                }
                if let Some(ov) = ov_opt {
                    self.heap.release(ov);
                }
                return Err(self.err_at("Modification of a read-only value attempted"));
            }
            let mut any_array_deleted = false;
            for idx_v in indices {
                if is_hash {
                    let del_val = if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                        match self.call_tied_container_method(tie_obj, SymId::DELETE_METHOD, &[idx_v], Context::Scalar) {
                            Some(res) => res?,
                            None => Value::UNDEF,
                        }
                    } else {
                        let k = idx_v.to_perl_string(&self.heap, &self.interner).into_owned();
                        if id == self.sig_hash_id {
                            let _ = self.sync_sig_entry(&k, Value::UNDEF);
                        }
                        if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                            m.remove(&k).unwrap_or(Value::UNDEF)
                        } else {
                            Value::UNDEF
                        }
                    };
                    if is_kv {
                        out_vals.push(idx_v);
                        out_vals.push(del_val);
                    } else {
                        self.heap.release(idx_v);
                        out_vals.push(del_val);
                    }
                } else {
                    let raw_idx = idx_v.to_i64(&self.heap);
                    let del_val = if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                        match self.call_tied_container_method(tie_obj, SymId::DELETE_METHOD, &[idx_v], Context::Scalar) {
                            Some(res) => res?,
                            None => Value::UNDEF,
                        }
                    } else {
                        let mut idx = raw_idx;
                        let del_slot = if let Some(HeapObj::Array(a)) = self.heap.get_mut(id) {
                            if idx < 0 { idx += a.len() as i64; }
                            if idx >= 0 && (idx as usize) < a.len() {
                                let u = idx as usize;
                                let prev = a[u];
                                a[u] = Value::UNDEF;
                                Some((u, prev))
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some((u, prev)) = del_slot {
                            any_array_deleted = true;
                            self.deleted_array_slots.entry(id).or_default().insert(u);
                            prev
                        } else {
                            Value::UNDEF
                        }
                    };
                    if is_kv {
                        self.heap.release(idx_v);
                        out_vals.push(Value::from_i64(raw_idx, &mut self.heap));
                        out_vals.push(del_val);
                    } else {
                        self.heap.release(idx_v);
                        out_vals.push(del_val);
                    }
                }
            }
            if !is_hash && any_array_deleted {
                let new_len = if let Some(HeapObj::Array(a)) = self.heap.get_mut(id) {
                    let slots_opt = self.deleted_array_slots.get(&id);
                    while let Some(&last_v) = a.last() {
                        let tail_idx = a.len() - 1;
                        if last_v.is_undef() && slots_opt.is_some_and(|s| s.contains(&tail_idx)) {
                            a.pop();
                        } else {
                            break;
                        }
                    }
                    Some(a.len())
                } else {
                    None
                };
                if let Some(nl) = new_len {
                    if let Some(slots) = self.deleted_array_slots.get_mut(&id) {
                        slots.retain(|&s| s < nl);
                        if slots.is_empty() {
                            self.deleted_array_slots.remove(&id);
                        }
                    }
                }
            }
        } else {
            for idx_v in indices {
                self.heap.release(idx_v);
            }
        }
        if let Some(ov) = ov_opt { self.heap.release(ov); }
        if ctx == Context::List {
            let len = out_vals.len() as i64;
            self.list_buf = out_vals;
            self.set_reg_owned(base, dst, Value::from_i48_unchecked(len));
        } else {
            let last = out_vals.pop().unwrap_or(Value::UNDEF);
            for v in out_vals {
                self.heap.release(v);
            }
            self.set_reg_owned(base, dst, last);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_store_global_op(&mut self, base: usize, sigil: GlobalSigil, pkg: SymId, name: SymId, src: Reg) -> VmResult<()> {
        let mut v = self.reg_at(base + src as usize);
        if sigil == GlobalSigil::Scalar {
            if pkg == SymId::MAIN && name == SymId::IRS {
                self.validate_irs(v)?;
            } else if pkg == SymId::MAIN && name == SymId::AUTOFLUSH {
                let nz = v.to_i64(&self.heap) != 0
                    || (v.is_float() && v.to_f64(&self.heap) != 0.0)
                    || v.as_exact_i128(&self.heap).is_some_and(|n| n != 0);
                let clamped = if nz { Value::ONE } else { Value::ZERO };
                v = clamped;
                self.set_reg_owned(base, src, clamped);
            } else if pkg == SymId::MAIN && self.interner.resolve(name) == "^TAINT" {
                return Err(self.err_at("Modification of a read-only value attempted"));
            } else if pkg == SymId::MAIN && name == SymId::INPUT_LINE_NO {
                if let Some(io_id) = self.last_read_io {
                    let ln = v.to_i64(&self.heap).max(0) as u64;
                    if let Some(HeapObj::Io(io)) = self.heap.get_mut(io_id) {
                        io.lineno = ln;
                    }
                }
            }
            let cid = self.ensure_global_scalar_cell(pkg, name);
            self.invalidate_pos_cell(cid);
            if !self.tied_scalars.is_empty()
                || !self.readonly_ids.is_empty()
                || self.has_lvalue_substr
                || Some(cid) == self.sv_undef_cell
                || Some(cid) == self.sv_yes_cell
                || Some(cid) == self.sv_no_cell
            {
                self.write_cell_maybe_tied(cid, v)?;
            } else {
                if !(pkg == SymId::MAIN && matches!(name, SymId::UNDERSCORE | SymId::IRS | SymId::AUTOFLUSH)) {
                    self.record_scalar_ic4(pkg, name, cid);
                }
                self.heap.cell_set(cid, v);
            }
        } else if sigil == GlobalSigil::Glob {
            if v.is_undef() {
                let wmask = self.caller_warnings_mask(0);
                let warn_flag = self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
                if warn_flag || (wmask & warn_flags::MISC) != 0 {
                    self.emit_runtime_warning(self.err_at("Undefined value assigned to typeglob"))?;
                }
            }
            self.assign_glob_value(pkg, name, v);
        } else if sigil == GlobalSigil::Code {
            if v.is_undef() {
                if let Some(&gid) = self.stashes.get(&(pkg, name)) {
                    let had_code = matches!(self.heap.get(gid), Some(HeapObj::Glob(g)) if g.code.is_some());
                    if had_code {
                        let stub = self.heap.alloc(HeapObj::Closure {
                            func_id: u32::MAX,
                            upvalues: Vec::new(),
                            package: pkg,
                        });
                        let old = if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                            g.code.replace(Value::from_heap(stub))
                        } else {
                            self.heap.release_id(stub);
                            None
                        };
                        if let Some(ov) = old {
                            if ov.is_heap() {
                                self.heap.release(ov);
                            }
                        }
                        self.bump_pkg_gen(pkg);
                        self.isa_epoch += 1;
                    }
                }
            } else {
                self.set_sub_val(pkg, name, v);
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_save_local_elem_op(&mut self, base: usize, target: Reg, key: Reg, is_hash: bool) -> VmResult<()> {
        let tv = self.reg_at(base + target as usize);
        if key >= Reg::MAX - 3 && key < Reg::MAX {
            if tv.as_blessable_or_target(&self.heap).is_some() {
                return Err(self.err_at("Can't localize through a reference"));
            }
            let raw = tv.to_perl_string(&self.heap, &self.interner).into_owned();
            let clean = raw.trim_start_matches("::");
            let (pkg, name) = if let Some(pos) = clean.rfind("::") {
                let p = if pos == 0 { "main" } else { &clean[..pos] };
                (self.interner.intern(p), self.interner.intern(&clean[pos + 2..]))
            } else {
                (self.current_package(), self.interner.intern(clean))
            };
            let gsig = match Reg::MAX - key {
                1 => GlobalSigil::Scalar,
                2 => GlobalSigil::Array,
                _ => GlobalSigil::Hash,
            };
            match gsig {
                GlobalSigil::Scalar => {
                    let old = self.get_global_scalar(pkg, name);
                    self.heap.retain(old);
                    let old_pos = if !self.pos_map.is_empty() {
                        let cid = self.ensure_global_scalar_cell(pkg, name);
                        self.pos_map.get_copied(&PosKey::Cell(cid, self.heap.slot_gen(cid)))
                    } else {
                        None
                    };
                    self.local_undo.push(LocalUndo::GlobalScalar { pkg, name, old, old_pos });
                    self.set_global_scalar(pkg, name, Value::UNDEF);
                }
                GlobalSigil::Array => {
                    for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                    let gid = self.get_or_create_glob(pkg, name);
                    let new_aid = self.heap.alloc(HeapObj::Array(Vec::new()));
                    let old_aid = if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                        g.array.replace(new_aid)
                    } else {
                        self.heap.release_id(new_aid);
                        None
                    };
                    self.local_undo.push(LocalUndo::GlobalArray { pkg, name, old_aid });
                }
                GlobalSigil::Hash => {
                    for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                    let gid = self.get_or_create_glob(pkg, name);
                    let new_hid = self.heap.alloc(HeapObj::Hash(PerlHash::new()));
                    let old_hid = if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                        g.hash.replace(new_hid)
                    } else {
                        self.heap.release_id(new_hid);
                        None
                    };
                    self.local_undo.push(LocalUndo::GlobalHash { pkg, name, old_hid });
                }
                _ => {}
            }
            return Ok(());
        }
        if key == Reg::MAX {
            if let Some(id) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
                if let Some(HeapObj::Glob(g)) = self.heap.get(id) {
                    let (pkg, name) = (g.package, g.name);
                    for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                    for e in &mut self.scalar_ic4 { e.0 = SymId::EMPTY; }
                    let fresh_gid = self.heap.alloc(HeapObj::Glob(GlobObj {
                        package: pkg,
                        name,
                        ..Default::default()
                    }));
                    let old_gid = self.stashes.insert((pkg, name), fresh_gid);
                    self.local_undo.push(LocalUndo::GlobalGlob {
                        pkg,
                        name,
                        old_gid,
                        fresh_gid,
                        saved_slots: None,
                    });
                    self.bump_pkg_gen(pkg);
                    self.isa_epoch += 1;
                }
            }
            return Ok(());
        }
        let kv = self.reg_at(base + key as usize);
        if let Some(id) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
            self.heap.retain_id(id);
            if is_hash {
                let k = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                let old = if let Some(HeapObj::Hash(m)) = self.heap.get(id) {
                    m.get(&k).copied()
                } else {
                    None
                };
                if let Some(o) = old { self.heap.retain(o); }
                self.local_undo.push(LocalUndo::HashElem { id, key: k, old });
            } else {
                let idx = kv.to_i64(&self.heap).max(0) as usize;
                let (old, orig_len) = if let Some(HeapObj::Array(arr)) = self.heap.get(id) {
                    (arr.get(idx).copied(), arr.len())
                } else {
                    (None, 0)
                };
                if let Some(o) = old { self.heap.retain(o); }
                self.local_undo.push(LocalUndo::ArrayElem { id, idx, old, orig_len });
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_assign_list_to_array_op(&mut self, base: usize, dst: Reg) -> VmResult<()> {
        self.list_written = false;
        let mut items = std::mem::take(&mut self.list_buf);
        if self.has_lvalue_substr {
            for slot in &mut items {
                if slot.as_heap().is_some_and(|id| matches!(self.heap.get(id), Some(HeapObj::LvalueSubstr { .. } | HeapObj::LvalueElem { .. }))) {
                    *slot = self.deref_lvalue_consume(*slot)?;
                }
            }
        }
        let tv = self.reg_at(base + dst as usize);
        let raw_id = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
        let resolved_id = raw_id.map(|id| {
            if let Some(HeapObj::Glob(g)) = self.heap.get(id) {
                let (gp, gn) = (g.package, g.name);
                self.get_global_array(gp, gn)
            } else {
                id
            }
        });
        if let Some(id) = resolved_id {
            if !self.each_iters.is_empty() {
                self.each_iters.remove(&id.0);
            }
            if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                if let Some(res) = self.call_tied_container_method(tie_obj, SymId::CLEAR_METHOD, &[], Context::Void) {
                    let r = res?;
                    self.heap.release(r);
                }
                if !items.is_empty() {
                    let extend_sym = self.interner.intern("EXTEND");
                    let len_v = Value::from_i64(items.len() as i64, &mut self.heap);
                    if let Some(res) = self.call_tied_container_method(tie_obj, extend_sym, &[len_v], Context::Void) {
                        let r = res?;
                        self.heap.release(r);
                    }
                    self.heap.release(len_v);
                }
                for (i, val) in items.into_iter().enumerate() {
                    let iv = Value::from_i64(i as i64, &mut self.heap);
                    if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[iv, val], Context::Void) {
                        let r = res?;
                        self.heap.release(r);
                    }
                    self.heap.release(iv);
                    self.heap.release(val);
                }
                return Ok(());
            }
            if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&id) {
                self.isa_epoch += 1;
                if let Some(pkgs) = self.isa_array_pkgs.get(&id).cloned() {
                    for p in pkgs {
                        self.bump_pkg_gen(p);
                    }
                }
            }
            if !self.deleted_array_slots.is_empty() {
                self.deleted_array_slots.remove(&id);
            }
            let mut old = if let Some(HeapObj::Array(a)) = self.heap.get_mut(id) {
                std::mem::replace(a, items)
            } else {
                items
            };
            for ov in old.drain(..) {
                self.heap.release(ov);
            }
            if !self.heap.pending_destroys.is_empty() {
                self.drain_destroys();
            }
            if self.list_buf.is_empty() && old.capacity() >= self.list_buf.capacity() {
                self.list_buf = old;
            }
            if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&id) {
                if let Some(pkgs) = self.isa_array_pkgs.get(&id).cloned() {
                    for p in pkgs {
                        self.check_isa_recursion(p)?;
                    }
                }
            }
        } else {
            let mut items = items;
            for v in items.drain(..) {
                self.heap.release(v);
            }
            if self.list_buf.is_empty() {
                self.list_buf = items;
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_assign_list_to_hash_op(&mut self, base: usize, dst: Reg, is_undef: bool) -> VmResult<()> {
        self.list_written = false;
        let mut items = std::mem::take(&mut self.list_buf);
        if self.has_lvalue_substr {
            for slot in &mut items {
                if slot.as_heap().is_some_and(|id| matches!(self.heap.get(id), Some(HeapObj::LvalueSubstr { .. } | HeapObj::LvalueElem { .. }))) {
                    *slot = self.deref_lvalue_consume(*slot)?;
                }
            }
        }
        let tv = self.reg_at(base + dst as usize);
        let raw_id = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
        let resolved_id = raw_id.map(|id| {
            if let Some(HeapObj::Glob(g)) = self.heap.get(id) {
                let (gp, gn) = (g.package, g.name);
                self.get_global_hash(gp, gn)
            } else {
                id
            }
        });
        if let Some(id) = resolved_id {
            if self.is_named_capture_hash(id) {
                for v in items {
                    self.heap.release(v);
                }
                return Err(self.err_at("Modification of a read-only value attempted"));
            }
            if !matches!(self.heap.get(id), Some(HeapObj::Hash(_))) {
                for v in items {
                    self.heap.release(v);
                }
                return Err(self.err_at("Not a HASH reference"));
            }
            if items.len() % 2 == 1 {
                let fidx = self.frames.len().saturating_sub(1);
                let warn_on = (self.frame_at(fidx).warnings_mask & warn_flags::MISC) != 0
                    || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
                if warn_on {
                    let is_single_ref = items.len() == 1
                        && items[0].as_ref_target(&self.heap).is_some_and(|tid| {
                            matches!(self.heap.get(tid), Some(HeapObj::Hash(_) | HeapObj::Array(_)))
                        });
                    let msg = if is_single_ref {
                        self.err_at("Reference found where even-sized list expected")
                    } else {
                        self.err_at("Odd number of elements in hash assignment")
                    };
                    let _ = self.emit_runtime_warning(msg);
                }
            }
            if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                if let Some(res) = self.call_tied_container_method(tie_obj, SymId::CLEAR_METHOD, &[], Context::Void) {
                    let r = res?;
                    self.heap.release(r);
                }
                let mut i = 0;
                while i < items.len() {
                    let kv = items[i];
                    let vv = items.get(i + 1).copied().unwrap_or(Value::UNDEF);
                    if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[kv, vv], Context::Void) {
                        let r = res?;
                        self.heap.release(r);
                    }
                    self.heap.release(kv);
                    if i + 1 < items.len() {
                        self.heap.release(vv);
                    }
                    i += 2;
                }
                return Ok(());
            }
            if items.is_empty() {
                if !self.each_iters.is_empty() {
                    self.each_iters.remove(&id.0);
                }
                let is_stash = if let Some(stash_pkg) = self.stash_hash_pkg(id) {
                    for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                    for e in &mut self.scalar_ic4 { e.0 = SymId::EMPTY; }
                    if !is_undef {
                        let keys: Vec<(SymId, SymId)> = self
                            .stashes
                            .keys()
                            .copied()
                            .filter(|&(p, _)| p == stash_pkg)
                            .collect();
                        for k in keys {
                            if let Some(gid) = self.stashes.remove(&k) {
                                self.heap.release_id(gid);
                            }
                        }
                        self.pkg_gens.insert(stash_pkg, 1);
                        self.isa_epoch += 1;
                    } else {
                        let pkg_str = self.interner.resolve(stash_pkg).to_owned();
                        let surviving_alias = self
                            .stash_equiv_names(&pkg_str)
                            .into_iter()
                            .find(|a| a != &pkg_str);
                        if let Some(alias_name) = surviving_alias {
                            let alias_sym = self.interner.intern(&alias_name);
                            let keys: Vec<(SymId, SymId)> = self
                                .stashes
                                .keys()
                                .copied()
                                .filter(|&(p, _)| p == stash_pkg)
                                .collect();
                            for k in keys {
                                if let Some(gid) = self.stashes.remove(&k) {
                                    if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                                        g.package = alias_sym;
                                    }
                                    self.heap.release_id(gid);
                                }
                            }
                            self.heap.rebless_all(stash_pkg, alias_sym);
                            self.pkg_gens.insert(stash_pkg, 1);
                            self.isa_epoch += 1;
                        } else {
                            let anon_sym = self.interner.intern("__ANON__");
                            self.anonymized_stashes.insert(stash_pkg);
                            let keys: Vec<(SymId, SymId)> = self
                                .stashes
                                .keys()
                                .copied()
                                .filter(|&(p, _)| p == stash_pkg)
                                .collect();
                            for k in keys {
                                if let Some(gid) = self.stashes.remove(&k) {
                                    if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                                        g.package = anon_sym;
                                    }
                                    self.heap.release_id(gid);
                                }
                            }
                            self.heap.rebless_all(stash_pkg, anon_sym);
                            self.pkg_gens.insert(stash_pkg, 1);
                            self.isa_epoch += 1;
                        }
                    }
                    true
                } else {
                    false
                };
                if !is_stash && id != self.sig_hash_id {
                    let needs_destroy_drain = self.heap.has_any_destroy
                        && matches!(self.heap.get(id), Some(HeapObj::Hash(m)) if m.has_any_heap_value());
                    if !needs_destroy_drain {
                        let old_map = match self.heap.get_mut(id) {
                            Some(HeapObj::Hash(m)) => std::mem::replace(m, PerlHash::new()),
                            _ => PerlHash::new(),
                        };
                        if !self.each_iters.is_empty() {
                            self.each_iters.remove(&id.0);
                        }
                        if !self.heap.has_any_destroy {
                            for ov in old_map.into_values_vec() {
                                if ov.is_heap() {
                                    self.heap.release(ov);
                                }
                            }
                        }
                        return Ok(());
                    }
                    let mut pop_cursor = 0usize;
                    loop {
                        let popped = match self.heap.get_mut(id) {
                            Some(HeapObj::Hash(m)) => m.pop_any_from(&mut pop_cursor),
                            _ => None,
                        };
                        let Some(ov) = popped else {
                            break;
                        };
                        if ov.is_heap() {
                            self.heap.release(ov);
                            if !self.heap.pending_destroys.is_empty() {
                                self.drain_destroys();
                            }
                        }
                    }
                    if !self.each_iters.is_empty() {
                        self.each_iters.remove(&id.0);
                    }
                    if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                        *m = PerlHash::new();
                    }
                    return Ok(());
                }
            }
            if !self.each_iters.is_empty() {
                self.each_iters.remove(&id.0);
            }
            let old_buckets = if !items.is_empty() {
                match self.heap.get(id) {
                    Some(HeapObj::Hash(m)) => m.bucket_stats().1,
                    _ => 0,
                }
            } else {
                0
            };
            let mut map = if old_buckets > 8 {
                PerlHash::with_capacity(old_buckets)
            } else {
                PerlHash::new()
            };
            let mut i = 0;
            while i < items.len() {
                let k = items[i].to_perl_string(&self.heap, &self.interner);
                let v = items.get(i + 1).copied().unwrap_or(Value::UNDEF);
                if id == self.sig_hash_id {
                    let ks = k.into_owned();
                    self.sync_sig_entry(&ks, v)?;
                    if let Some(old) = map.insert(ks, v) {
                        self.heap.release(old);
                    }
                } else if let Some(old) = map.insert_borrowed(&k, v) {
                    self.heap.release(old);
                }
                self.heap.release(items[i]);
                i += 2;
            }
            let old = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                std::mem::replace(m, map)
            } else {
                map
            };
            for ov in old.into_values_vec() {
                self.heap.release(ov);
            }
            if !self.heap.pending_destroys.is_empty() {
                self.drain_destroys();
            }
        } else {
            for v in items {
                self.heap.release(v);
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_use_module_op(&mut self, fidx: usize, negated: bool, mod_sym: SymId, has_args: bool) -> VmResult<()> {
        let mod_name = self.interner.resolve(mod_sym).to_owned();
        let args = if has_args {
            Some(std::mem::take(&mut self.list_buf))
        } else {
            None
        };
        if mod_name == "re" {
            if let Some(ref a) = args {
                for &v in a {
                    let s = v.to_perl_string(&self.heap, &self.interner);
                    if matches!(s.as_ref(), "debug" | "Debug" | "debugcolor") {
                        self.re_debug = !negated;
                        if negated {
                            self.re_debug_last_dyn = None;
                        }
                    }
                }
            } else if negated {
                self.re_debug = false;
                self.re_debug_last_dyn = None;
            }
        }
        let pkg = self.frame_at(fidx).package;
        stdlib::load_module(self, &mod_name, negated, args, pkg)
    }

    #[cold]
    #[inline(never)]
    fn exec_push_case_mode_op(&mut self, mode: u8) {
        let cm = match mode {
            0 => CaseMode::UpperNext,
            1 => CaseMode::LowerNext,
            2 => CaseMode::UpperAll,
            3 => CaseMode::LowerAll,
            4 => CaseMode::QuoteMeta,
            _ => CaseMode::End,
        };
        self.case_buf.push((Some(cm), String::new()));
    }

    #[cold]
    #[inline(never)]
    fn exec_push_case_text_op(&mut self, base: usize, src: Reg) {
        let s = self.reg_at(base + src as usize).to_perl_string(&self.heap, &self.interner).into_owned();
        self.case_buf.push((None, s));
    }

    #[inline(never)]
    fn exec_split_space_to_array_op(&mut self, base: usize, dst_arr: Reg, src_str: Reg) -> VmResult<()> {
        let arr_v = self.reg_at(base + dst_arr as usize);
        let str_v = self.reg_at(base + src_str as usize);
        let Some(arr_id) = arr_v.as_heap() else {
            return Ok(());
        };
        let is_tied = self.tied_arrays.get_live(arr_id, &self.heap).is_some();
        let mut sbuf = [0u8; 512];
        let owned_str: String;
        let bytes: &[u8] = if let Some((b, l)) = str_v.as_small_str() {
            sbuf[..l].copy_from_slice(&b[..l]);
            &sbuf[..l]
        } else if let Some(sid) = str_v.as_heap() {
            if let Some(HeapObj::Str(s)) = self.heap.get(sid) {
                if s.len() <= 512 {
                    sbuf[..s.len()].copy_from_slice(s.as_bytes());
                    &sbuf[..s.len()]
                } else {
                    owned_str = s.clone();
                    owned_str.as_bytes()
                }
            } else {
                owned_str = str_v.to_perl_string(&self.heap, &self.interner).into_owned();
                owned_str.as_bytes()
            }
        } else {
            owned_str = str_v.to_perl_string(&self.heap, &self.interner).into_owned();
            owned_str.as_bytes()
        };
        let mut vec = if !is_tied {
            if let Some(HeapObj::Array(a)) = self.heap.get_mut(arr_id) {
                std::mem::take(a)
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        for old in vec.drain(..) {
            if old.is_heap() {
                self.heap.release(old);
            }
        }
        let sl = bytes.len();
        if bytes.is_ascii() {
            let mut i = 0usize;
            while i < sl {
                while i < sl && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                    i += 1;
                }
                if i >= sl {
                    break;
                }
                let start = i;
                while i < sl && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
                    i += 1;
                }
                let tok = unsafe { std::str::from_utf8_unchecked(&bytes[start..i]) };
                let sv = self.heap.alloc_str_val(tok);
                vec.push(sv);
            }
        } else {
            let s = unsafe { std::str::from_utf8_unchecked(bytes) };
            for tok in s.split_whitespace() {
                let sv = self.heap.alloc_str_val(tok);
                vec.push(sv);
            }
        }
        if is_tied {
            let saved_list = std::mem::replace(&mut self.list_buf, vec);
            let res = self.exec_assign_list_to_array_op(base, dst_arr);
            self.list_buf = saved_list;
            return res;
        }
        if let Some(HeapObj::Array(a)) = self.heap.get_mut(arr_id) {
            *a = vec;
        } else {
            for v in vec {
                if v.is_heap() {
                    self.heap.release(v);
                }
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn exec_split_lit_to_array_op(&mut self, fid: usize, base: usize, dst_arr: Reg, src_str: Reg, sep_idx: u32) -> VmResult<()> {
        let arr_v = self.reg_at(base + dst_arr as usize);
        let str_v = self.reg_at(base + src_str as usize);
        let Some(arr_id) = arr_v.as_heap() else {
            return Ok(());
        };
        let is_tied = self.tied_arrays.get_live(arr_id, &self.heap).is_some();
        let sep = self.sub_at(fid).const_strs[sep_idx as usize].clone();
        let text = str_v.to_perl_string(&self.heap, &self.interner).into_owned();
        let mut vec = if !is_tied {
            if let Some(HeapObj::Array(a)) = self.heap.get_mut(arr_id) {
                std::mem::take(a)
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        for old in vec.drain(..) {
            if old.is_heap() {
                self.heap.release(old);
            }
        }
        if !sep.is_empty() {
            let mut parts: Vec<&str> = text.split(sep.as_str()).collect();
            while parts.last() == Some(&"") {
                parts.pop();
            }
            for p in parts {
                let sv = self.heap.alloc_str_val(p);
                vec.push(sv);
            }
        } else {
            for ch in text.chars() {
                let mut b = [0u8; 4];
                let s = ch.encode_utf8(&mut b);
                let sv = self.heap.alloc_str_val(s);
                vec.push(sv);
            }
        }
        if is_tied {
            let saved_list = std::mem::replace(&mut self.list_buf, vec);
            let res = self.exec_assign_list_to_array_op(base, dst_arr);
            self.list_buf = saved_list;
            return res;
        }
        if let Some(HeapObj::Array(a)) = self.heap.get_mut(arr_id) {
            *a = vec;
        } else {
            for v in vec {
                if v.is_heap() {
                    self.heap.release(v);
                }
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_deref_op(&mut self, fidx: usize, base: usize, dst: Reg, src: Reg, sigil: GlobalSigil) -> VmResult<()> {
        let mut v = self.reg_at(base + src as usize);
        if matches!(sigil, GlobalSigil::Array | GlobalSigil::Hash) {
            if let Some(ov) = self.resolve_overload_container(v, sigil == GlobalSigil::Hash)? {
                self.set_reg_owned(base, dst, ov);
                if let Some(tid) = ov.as_ref_target(&self.heap).or_else(|| ov.as_heap()) {
                    self.set_reg(base, dst, Value::from_heap(tid));
                }
                return Ok(());
            }
        }
        if let Some(tid) = v.as_ref_target(&self.heap).or_else(|| {
            if sigil == GlobalSigil::Scalar {
                None
            } else {
                v.as_heap()
                    .filter(|&id| matches!(self.heap.get(id), Some(HeapObj::Glob(_))))
            }
        }) {
            let glob_info = match self.heap.get(tid) {
                Some(HeapObj::Glob(g)) => Some((g.package, g.name, g.array, g.hash, g.code)),
                _ => None,
            };
            let out = if let Some((gpkg, gname, gar, gha, gco)) = glob_info {
                match sigil {
                    GlobalSigil::Scalar => Value::from_heap(tid),
                    GlobalSigil::Array => {
                        let aid = gar.unwrap_or_else(|| self.get_global_array(gpkg, gname));
                        Value::from_heap(aid)
                    }
                    GlobalSigil::Hash => {
                        let hid = if gname == SymId::EMPTY {
                            self.get_global_hash(gpkg, gname)
                        } else {
                            gha.unwrap_or_else(|| self.get_global_hash(gpkg, gname))
                        };
                        Value::from_heap(hid)
                    }
                    GlobalSigil::Code => gco.unwrap_or(Value::UNDEF),
                    GlobalSigil::Glob => Value::from_heap(tid),
                }
            } else {
                match self.heap.get(tid) {
                    Some(HeapObj::ScalarCell(inner)) if sigil == GlobalSigil::Scalar => *inner,
                    Some(HeapObj::LvalueSubstr { target, offset, len, is_vec }) if sigil == GlobalSigil::Scalar => {
                        let (t, o, l, iv) = (*target, *offset, *len, *is_vec);
                        let sv = self.read_lvalue_substr(t, o, l, iv)?;
                        self.set_reg_owned(base, dst, sv);
                        return Ok(());
                    }
                    Some(HeapObj::LvalueElem { .. }) if sigil == GlobalSigil::Scalar => {
                        let sv = self.deref_lvalue_elem_maybe_tied(Value::from_heap(tid), tid)?;
                        self.set_reg_owned(base, dst, sv);
                        return Ok(());
                    }
                    Some(HeapObj::Regex(_)) if sigil == GlobalSigil::Scalar => {
                        self.regex_scalars.get(&tid).copied().unwrap_or(Value::from_heap(tid))
                    }
                    Some(HeapObj::Io(_)) if sigil == GlobalSigil::Glob => {
                        self.heap.retain_id(tid);
                        let gid = self.heap.alloc(HeapObj::Glob(GlobObj {
                            package: SymId::MAIN,
                            name: SymId::EMPTY,
                            io: Some(tid),
                            ..Default::default()
                        }));
                        self.set_reg_owned(base, dst, Value::from_heap(gid));
                        return Ok(());
                    }
                    Some(HeapObj::Io(_)) if sigil == GlobalSigil::Scalar => {
                        return Err(self.err_at("Not a SCALAR reference"));
                    }
                    Some(HeapObj::Io(_)) if sigil == GlobalSigil::Array => {
                        return Err(self.err_at("Not an ARRAY reference"));
                    }
                    Some(HeapObj::Hash(_)) if sigil == GlobalSigil::Hash => Value::from_heap(tid),
                    _ if sigil == GlobalSigil::Hash => {
                        return Err(self.err_at("Not a HASH reference"));
                    }
                    _ => Value::from_heap(tid),
                }
            };
            self.set_reg(base, dst, out);
        } else if matches!(
            (sigil, v.as_heap().and_then(|id| self.heap.get(id))),
            (GlobalSigil::Array, Some(HeapObj::Array(_)))
                | (GlobalSigil::Hash, Some(HeapObj::Hash(_)))
                | (GlobalSigil::Scalar, Some(HeapObj::Regex(_)))
                | (GlobalSigil::Code, Some(HeapObj::Closure { .. }))
        ) {
            if sigil == GlobalSigil::Scalar {
                if let Some(tid) = v.as_heap() {
                    if let Some(&sv) = self.regex_scalars.get(&tid) {
                        self.set_reg(base, dst, sv);
                        return Ok(());
                    }
                }
            }
            self.set_reg(base, dst, v);
        } else if sigil == GlobalSigil::Glob {
            if v.as_heap().and_then(|id| self.heap.get(id)).map(|o| matches!(o, HeapObj::Glob(_))).unwrap_or(false) {
                self.set_reg(base, dst, v);
            } else {
                if (self.frame_at(fidx).warnings_mask & warn_flags::STRICT_REFS) != 0 {
                    if v.is_undef() {
                        return Err(self.err_at("Can't use an undefined value as a symbol reference"));
                    }
                    let ns = v.to_perl_string(&self.heap, &self.interner).into_owned();
                    return Err(self.err_strict_ref(&ns, "symbol"));
                }
                let ns = v.to_perl_string(&self.heap, &self.interner).into_owned();
                let cur_pkg = self.frame_at(fidx).package;
                let (gpkg, gsym) = if ns == "::" {
                    (SymId::MAIN, self.interner.intern("main::"))
                } else if let Some(pos) = ns.rfind("::") {
                    let p = &ns[..pos];
                    let s = &ns[pos + 2..];
                    (if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) }, self.interner.intern(s))
                } else {
                    (cur_pkg, self.interner.intern(&ns))
                };
                let gid = self.get_or_create_glob(gpkg, gsym);
                self.materialized_gvs.insert((gpkg, gsym));
                self.set_reg(base, dst, Value::from_heap(gid));
            }
        } else if v.as_heap().and_then(|id| self.heap.get(id)).map(|o| matches!(o, HeapObj::Glob(_))).unwrap_or(false) {
            let id = v.as_heap().unwrap();
            let glob_info = match self.heap.get(id) {
                Some(HeapObj::Glob(g)) => Some((g.package, g.name, g.scalar, g.array, g.hash, g.code)),
                _ => None,
            };
            let out = if let Some((gpkg, gname, gsc, gar, gha, gco)) = glob_info {
                match sigil {
                    GlobalSigil::Scalar => gsc.map(|sc| self.heap.cell_get(sc)).unwrap_or(Value::UNDEF),
                    GlobalSigil::Array => {
                        let aid = gar.unwrap_or_else(|| self.get_global_array(gpkg, gname));
                        Value::from_heap(aid)
                    }
                    GlobalSigil::Hash => {
                        let hid = if gname == SymId::EMPTY {
                            self.get_global_hash(gpkg, gname)
                        } else {
                            gha.unwrap_or_else(|| self.get_global_hash(gpkg, gname))
                        };
                        Value::from_heap(hid)
                    }
                    GlobalSigil::Code => gco.unwrap_or(Value::UNDEF),
                    GlobalSigil::Glob => Value::from_heap(id),
                }
            } else {
                Value::UNDEF
            };
            self.set_reg(base, dst, out);
        } else if sigil == GlobalSigil::Scalar {
            if let Some(id) = v.as_heap().filter(|&id| matches!(self.heap.get(id), Some(HeapObj::Regex(_)))) {
                let out = self.regex_scalars.get(&id).copied().unwrap_or(Value::UNDEF);
                self.set_reg(base, dst, out);
            } else if !v.is_undef() {
                let ns = v.to_perl_string(&self.heap, &self.interner).into_owned();
                if (self.frame_at(fidx).warnings_mask & warn_flags::STRICT_REFS) != 0 {
                    return Err(self.err_strict_ref(&ns, "SCALAR"));
                }
                let cid = self.resolve_symbolic_scalar_cell(&ns);
                let out = self.heap.cell_get(cid);
                self.set_reg(base, dst, out);
            } else {
                if (self.frame_at(fidx).warnings_mask & warn_flags::STRICT_REFS) != 0 {
                    return Err(self.err_at("Can't use an undefined value as a SCALAR reference"));
                }
                self.set_reg_owned(base, dst, Value::UNDEF);
            }
        } else if !v.is_undef() {
            let ns = v.to_perl_string(&self.heap, &self.interner).into_owned();
            if matches!(sigil, GlobalSigil::Array | GlobalSigil::Hash | GlobalSigil::Code)
                && (self.frame_at(fidx).warnings_mask & warn_flags::STRICT_REFS) != 0
            {
                let kind = match sigil {
                    GlobalSigil::Array => "an ARRAY",
                    GlobalSigil::Hash => "a HASH",
                    GlobalSigil::Code => "a subroutine",
                    _ => "a SCALAR",
                };
                return Err(format!(
                    "Can't use string (\"{}\") as {} ref while \"strict refs\" in use at {} line {}.\n",
                    ns,
                    kind,
                    self.current_file(),
                    self.current_line()
                ));
            }
            let normalized = if ns.contains('\'') { ns.replace('\'', "::") } else { ns };
            let cur_pkg = self.frame_at(fidx).package;
            let (gpkg, gsym) = if let Some(pos) = normalized.rfind("::") {
                let p = &normalized[..pos];
                let s = &normalized[pos + 2..];
                (if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) }, self.interner.intern(s))
            } else {
                (cur_pkg, self.interner.intern(&normalized))
            };
            let out = match sigil {
                GlobalSigil::Array => Value::from_heap(self.get_global_array(gpkg, gsym)),
                GlobalSigil::Hash => Value::from_heap(self.get_global_hash(gpkg, gsym)),
                GlobalSigil::Code => {
                    self.ensure_builtin_pkg_loaded(gpkg);
                    if let Some(cv) = self.find_sub_in_pkg(gpkg, gsym) {
                        cv
                    } else {
                        self.declare_perl_sub_stub(gpkg, gsym);
                        self.find_sub_in_pkg(gpkg, gsym).unwrap_or(Value::UNDEF)
                    }
                }
                GlobalSigil::Glob => {
                    self.materialized_gvs.insert((gpkg, gsym));
                    Value::from_heap(self.get_or_create_glob(gpkg, gsym))
                }
                _ => Value::UNDEF,
            };
            self.set_reg(base, dst, out);
        } else {
            if matches!(sigil, GlobalSigil::Array | GlobalSigil::Hash)
                && (self.frame_at(fidx).warnings_mask & warn_flags::STRICT_REFS) != 0
            {
                let kind = if sigil == GlobalSigil::Array { "an ARRAY" } else { "a HASH" };
                return Err(self.err_at_cur_parts("Can't use an undefined value as ", kind, " reference"));
            }
            let _ = &mut v;
            self.set_reg_owned(base, dst, Value::UNDEF);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn resolve_dyn_regex(&mut self, fid: usize, ip: usize, base: usize, pat_reg: Reg, flags_str: u32) -> VmResult<Rc<CompiledRegex>> {
        let fs = self.sub_at(fid).const_strs[flags_str as usize].clone();
        let is_once = fs.contains('o');
        if is_once {
            if let Some(cached) = self.once_regex_cache.get(&(fid, ip)) {
                return Ok(Rc::clone(cached));
            }
        }
        let pv = self.reg_at(base + pat_reg as usize);
        let (rx, compiled_pat, compiled_flags) = if let Some(id) = pv.as_blessable_or_target(&self.heap).filter(|id| matches!(self.heap.get(*id), Some(HeapObj::Regex(_)))) {
            let r = match self.heap.get(id) {
                Some(HeapObj::Regex(r)) => Rc::clone(r),
                _ => unreachable!(),
            };
            if fs.is_empty() {
                (r, None, RegexFlags::default())
            } else {
                let merged = merge_regex_flags(r.flags, RegexFlags::from_str(&fs));
                let pat = r.pattern.clone();
                (self.regex_cache.get_or_compile(&pat, merged)?, Some(pat), merged)
            }
        } else {
            let pat = pv.to_perl_string(&self.heap, &self.interner).into_owned();
            let fl = RegexFlags::from_str(&fs);
            (self.regex_cache.get_or_compile(&pat, fl)?, Some(pat), fl)
        };
        if self.re_debug {
            if let Some(pat) = compiled_pat {
                let is_utf8 = !pat.is_ascii()
                    && (pat.chars().any(|c| (c as u32) > 0xff)
                        || pv.as_heap().is_some_and(|id| !self.heap.str_is_ascii(id).unwrap_or(true)));
                self.maybe_emit_dyn_re_debug(fid, ip, &pat, &fs, is_utf8, compiled_flags);
            }
        }
        if is_once {
            self.once_regex_cache.insert((fid, ip), Rc::clone(&rx));
        }
        Ok(rx)
    }

    #[cold]
    #[inline(never)]
    fn resolve_sym_array_target(&mut self, tgt: Value, raw_tid: Option<GcId>) -> VmResult<Option<GcId>> {
        if let Some(id) = raw_tid {
            if let Some(HeapObj::Glob(g)) = self.heap.get(id) {
                return Ok(g.array);
            }
        }
        let is_str = tgt.is_small_str()
            || raw_tid
                .and_then(|id| self.heap.get(id))
                .map(|o| matches!(o, HeapObj::Str(_)))
                .unwrap_or(false);
        if !is_str {
            return Ok(raw_tid);
        }
        let ns = tgt.to_perl_string(&self.heap, &self.interner).into_owned();
        let strict_refs = self
            .frames
            .last()
            .is_some_and(|f| (f.warnings_mask & warn_flags::STRICT_REFS) != 0);
        if strict_refs {
            return Err(self.err_at_cur_parts("Can't use string (\"", &ns, "\") as an ARRAY ref while \"strict refs\" in use"));
        }
        let (gpkg, gsym) = if let Some(pos) = ns.rfind("::") {
            let p = &ns[..pos];
            let s = &ns[pos + 2..];
            (if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) }, self.interner.intern(s))
        } else {
            let cur_pkg = self.frames.last().map(|f| f.package).unwrap_or(SymId::MAIN);
            (cur_pkg, self.interner.intern(&ns))
        };
        Ok(Some(self.get_global_array(gpkg, gsym)))
    }

    #[cold]
    #[inline(never)]
    fn exec_die_builtin(&mut self, args: &mut Vec<Value>) -> VmResult<()> {
        let file = self.current_file();
        let line = self.current_line();
        let (die_obj, die_msg): (Option<Value>, String) = if args.len() == 1
            && args[0].as_blessable_or_target(&self.heap).is_some()
        {
            let obj = args[0];
            self.heap.retain(obj);
            let msg = if !self.overloads.is_empty() && self.is_overloaded(obj) {
                self.overload_to_perl_string(obj)?
            } else {
                obj.to_perl_string(&self.heap, &self.interner).into_owned()
            };
            (Some(obj), msg)
        } else if args.is_empty()
            || (args.len() == 1
                && args[0].as_blessable_or_target(&self.heap).is_none()
                && args[0].to_perl_string(&self.heap, &self.interner).is_empty())
        {
            let cur_err = self.read_cell_maybe_tied(self.eval_err_cell)?;
            if cur_err.as_blessable_or_target(&self.heap).is_some() {
                let mut obj = cur_err;
                // Call `$@->PROPAGATE($file, $line)` if blessed object has PROPAGATE method
                let prop_sym = self.interner.intern("PROPAGATE");
                let fv = self.heap.alloc_str(file.clone());
                let lv = Value::from_i48_unchecked(line as i64);
                let pres_opt = self.call_tied_container_method(obj, prop_sym, &[fv, lv], Context::Scalar);
                self.heap.release(fv);
                if let Some(pres) = pres_opt {
                    let new_obj = pres?;
                    self.heap.release(obj);
                    obj = new_obj;
                }
                let msg = if !self.overloads.is_empty() && self.is_overloaded(obj) {
                    self.overload_to_perl_string(obj)?
                } else {
                    obj.to_perl_string(&self.heap, &self.interner).into_owned()
                };
                if obj.as_blessable_or_target(&self.heap).is_some() {
                    (Some(obj), msg)
                } else {
                    self.heap.release(obj);
                    (None, msg)
                }
            } else {
                let prev = cur_err.to_perl_string(&self.heap, &self.interner).into_owned();
                self.heap.release(cur_err);
                if !prev.is_empty() {
                    (None, format!("{}\t...propagated at {} line {}.\n", prev, file, line))
                } else {
                    (None, format!("Died at {} line {}.\n", file, line))
                }
            }
        } else {
            let mut m = String::new();
            for a in args.iter() {
                m.push_str(&a.to_perl_string(&self.heap, &self.interner));
            }
            if m.is_empty() {
                m.push_str("Died");
            }
            if !m.ends_with('\n') {
                m.push_str(&format!(" at {} line {}.\n", file, line));
            }
            (None, m)
        };
        for a in args.drain(..) {
            if a.is_heap() {
                self.heap.release(a);
            }
        }
        // Invoke `$SIG{__DIE__}` if installed (receives exact ref/object or string message)
        if self.has_sig_handlers && !self.in_die_handler {
            if let Some(die_cb) = self.resolve_sig_handler_by_name("__DIE__") {
                let arg_val = if let Some(obj) = die_obj {
                    self.heap.retain(obj);
                    obj
                } else {
                    self.heap.alloc_str(die_msg.clone())
                };
                self.heap.retain(die_cb);
                self.in_die_handler = true;
                self.die_hook_fired = true;
                let cr = self.call_value(die_cb, vec![arg_val], Context::Void);
                self.in_die_handler = false;
                self.heap.release(die_cb);
                match cr {
                    Ok(rv) => self.heap.release(rv),
                    Err(e) => {
                        if let Some(obj) = die_obj {
                            self.heap.release(obj);
                        }
                        return Err(e);
                    }
                }
            }
        }
        if let Some(obj) = die_obj {
            if let Some(prev) = self.pending_die_obj.replace(obj) {
                self.heap.release(prev);
            }
        }
        Err(die_msg)
    }

    #[cold]
    #[inline(never)]
    fn exec_warn_builtin(&mut self, base: usize, dst: Reg, args: &mut Vec<Value>) -> VmResult<()> {
        let file = self.current_file();
        let line = self.current_line();
        let warn_cb = if self.has_sig_handlers && !self.in_warn_handler {
            self.resolve_sig_handler_by_name("__WARN__")
        } else {
            None
        };
        let mut ref_arg: Option<Value> = None;
        let mut msg = String::new();
        if args.len() == 1 && args[0].as_blessable_or_target(&self.heap).is_some() {
            let obj = args[0];
            if warn_cb.is_some() {
                self.heap.retain(obj);
                ref_arg = Some(obj);
            } else {
                let s = if !self.overloads.is_empty() && self.is_overloaded(obj) {
                    self.overload_to_perl_string(obj)?
                } else {
                    obj.to_perl_string(&self.heap, &self.interner).into_owned()
                };
                msg.push_str(&s);
            }
        } else {
            for a in args.iter() {
                let s = if !self.overloads.is_empty() && self.is_overloaded(*a) {
                    self.overload_to_perl_string(*a)?
                } else {
                    a.to_perl_string(&self.heap, &self.interner).into_owned()
                };
                msg.push_str(&s);
            }
            if msg.is_empty() {
                let cur_err = self.read_cell_maybe_tied(self.eval_err_cell)?;
                if cur_err.as_blessable_or_target(&self.heap).is_some() {
                    if warn_cb.is_some() {
                        ref_arg = Some(cur_err);
                    } else {
                        msg = cur_err.to_perl_string(&self.heap, &self.interner).into_owned();
                        self.heap.release(cur_err);
                    }
                } else {
                    let es = cur_err.to_perl_string(&self.heap, &self.interner).into_owned();
                    self.heap.release(cur_err);
                    if !es.is_empty() {
                        msg = format!("{}\t...caught at {} line {}.\n", es, file, line);
                    } else {
                        msg = format!("Warning: something's wrong at {} line {}.\n", file, line);
                    }
                }
            }
        }
        if ref_arg.is_none() && !msg.ends_with('\n') {
            msg.push_str(&format!(" at {} line {}.\n", file, line));
        }
        for a in args.drain(..) {
            if a.is_heap() {
                self.heap.release(a);
            }
        }
        if self.list_buf.is_empty() && args.capacity() > self.list_buf.capacity() {
            self.list_buf = std::mem::take(args);
        }
        if let Some(cb) = warn_cb {
            let mv = if let Some(r) = ref_arg {
                r
            } else {
                self.heap.alloc_str(msg)
            };
            self.heap.retain(cb);
            self.in_warn_handler = true;
            let cr = self.call_value(cb, vec![mv], Context::Void);
            self.in_warn_handler = false;
            self.heap.release(cb);
            let rv = cr?;
            self.heap.release(rv);
            self.set_reg_owned(base, dst, Value::ONE);
            return Ok(());
        }
        if let Some(r) = ref_arg {
            self.heap.release(r);
        }
        // Emit "Wide character in warn" when writing >0xFF chars to non-UTF8 STDERR
        let stderr_sym = self.interner.intern("STDERR");
        let stderr_utf8 = (self.unicode_flags & 4) != 0
            || self
                .get_std_io(stderr_sym)
                .and_then(|id| match self.heap.get(id) {
                    Some(HeapObj::Io(io)) => Some(io.utf8_layer),
                    _ => None,
                })
                .unwrap_or(false);
        if !stderr_utf8 && msg.chars().any(|c| (c as u32) > 0xFF) {
            let wide = format!("Wide character in warn at {} line {}.\n", file, line);
            let _ = self.write_stderr(wide.as_bytes());
        }
        if !stderr_utf8 && msg.chars().all(|c| (c as u32) <= 0xFF) {
            let raw: Vec<u8> = msg.chars().map(|c| c as u8).collect();
            self.write_stderr(&raw)?;
        } else {
            self.write_stderr(msg.as_bytes())?;
        }
        self.set_reg_owned(base, dst, Value::ONE);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn is_glob_name_defined(&self, s: &str) -> bool {
        let (pkg_opt, short_str, is_main_or_unqual) = if let Some(idx) = s.rfind("::") {
            let p_str = &s[..idx];
            let norm_p = if idx == 0 { "main" } else { normalize_pkg_name(p_str) };
            let p = self.interner.get(norm_p);
            (p, &s[idx + 2..], norm_p == "main")
        } else {
            (Some(self.current_package()), s, true)
        };
        if let (Some(pkg), Some(short)) = (pkg_opt, self.interner.get(short_str)) {
            if self.stashes.contains_key(&(pkg, short)) {
                return true;
            }
        }
        if !is_main_or_unqual || short_str.is_empty() {
            return false;
        }
        if matches!(
            short_str,
            "SIG" | "ENV" | "INC" | "ARGV" | "ARGVOUT" | "STDIN" | "STDOUT" | "STDERR"
        ) {
            return true;
        }
        let bytes = short_str.as_bytes();
        if bytes.iter().all(|b| b.is_ascii_digit()) {
            return true;
        }
        if bytes.len() == 1 {
            let b = bytes[0];
            if (1..=31).contains(&b)
                || matches!(
                    b,
                    b'&' | b'`' | b'\'' | b':' | b'?' | b'!' | b'_' | b'-' | b'[' | b'^'
                        | b'~' | b'=' | b'%' | b'.' | b'(' | b')' | b'<' | b'>' | b'\\'
                        | b'/' | b'$' | b'|' | b'+' | b';' | b']' | b'#' | b'*' | b'@'
                        | b',' | b'"'
                )
            {
                return true;
            }
        }
        if bytes[0] >= 1 && bytes[0] <= 26 {
            let rest = &short_str[1..];
            return matches!(
                (bytes[0], rest),
                (15, "PEN")
                    | (20, "AINT")
                    | (21, "NICODE")
                    | (21, "TF8LOCALE")
                    | (21, "TF8CACHE")
                    | (23, "ARNING_BITS")
                    | (12, "AST_FH")
                    | (5, "NCODING")
                    | (7, "LOBAL_PHASE")
                    | (3, "HILD_ERROR_NATIVE")
                    | (18, "E_TRIE_MAXBUF")
                    | (18, "E_DEBUG_FLAGS")
                    | (23, "IDE_SYSTEM_CALLS")
                    | (13, "ATCH")
                    | (16, "REMATCH")
                    | (16, "OSTMATCH")
                    | (19, "AFE_LOCALES")
                    | (13, "AX_NESTED_EVAL_BEGIN_BLOCKS")
            );
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn tied_array_allows_negative_indices(&self, tie_obj: Value) -> bool {
        let Some(tid) = tie_obj.as_blessable_or_target(&self.heap) else {
            return false;
        };
        let Some(pkg) = self.heap.blessed(tid) else {
            return false;
        };
        let Some(sym) = self.interner.get("NEGATIVE_INDICES") else {
            return false;
        };
        self.get_global_scalar(pkg, sym).is_truthy(&self.heap)
    }

    #[cold]
    #[inline(never)]
    fn resolve_sym_hash_target(&mut self, tgt: Value, raw_tid: Option<GcId>) -> VmResult<Option<GcId>> {
        if let Some(id) = raw_tid {
            match self.heap.get(id) {
                Some(HeapObj::Glob(g)) => return Ok(g.hash),
                Some(HeapObj::Hash(_)) => return Ok(Some(id)),
                Some(HeapObj::Str(_)) => {}
                _ => {
                    return Err(self.err_at("Not a HASH reference"));
                }
            }
        }
        let is_str = tgt.is_small_str()
            || raw_tid
                .and_then(|id| self.heap.get(id))
                .map(|o| matches!(o, HeapObj::Str(_)))
                .unwrap_or(false);
        if !is_str {
            return Ok(raw_tid);
        }
        let ns = tgt.to_perl_string(&self.heap, &self.interner).into_owned();
        let strict_refs = self
            .frames
            .last()
            .is_some_and(|f| (f.warnings_mask & warn_flags::STRICT_REFS) != 0);
        if strict_refs {
            return Err(self.err_strict_ref(&ns, "HASH"));
        }
        let (gpkg, gsym) = if let Some(pos) = ns.rfind("::") {
            let p = &ns[..pos];
            let s = &ns[pos + 2..];
            (
                if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) },
                self.interner.intern(s),
            )
        } else {
            let cur_pkg = self.frames.last().map(|f| f.package).unwrap_or(SymId::MAIN);
            (cur_pkg, self.interner.intern(&ns))
        };
        Ok(Some(self.get_global_hash(gpkg, gsym)))
    }

    #[cold]
    #[inline(never)]
    fn exec_index_delete_op(&mut self, base: usize, dst: Reg, target: Reg, key: Reg, is_hash: bool) -> VmResult<()> {
        let tv = self.reg_at(base + target as usize);
        let kv = self.reg_at(base + key as usize);
        let ov_opt = self.resolve_overload_container(tv, is_hash)?;
        let tgt = ov_opt.unwrap_or(tv);
        let raw_tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let tid = if is_hash {
            self.resolve_sym_hash_target(tgt, raw_tid)?
        } else {
            raw_tid
        };
        let removed = if let Some(id) = tid {
            if is_hash {
                if self.is_named_capture_hash(id) {
                    if let Some(ov) = ov_opt {
                        self.heap.release(ov);
                    }
                    return Err(self.err_at("Modification of a read-only value attempted"));
                }
                if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                    match self.call_tied_container_method(tie_obj, SymId::DELETE_METHOD, &[kv], Context::Scalar) {
                        Some(res) => res?,
                        None => Value::UNDEF,
                    }
                } else {
                    let sbuf: [u8; 6];
                    let owned: String;
                    let k_ref: &str = if let Some((b, l)) = kv.as_small_str() {
                        sbuf = b;
                        unsafe { std::str::from_utf8_unchecked(&sbuf[..l]) }
                    } else {
                        owned = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                        owned.as_str()
                    };
                    if id == self.sig_hash_id {
                        let _ = self.sync_sig_entry(k_ref, Value::UNDEF);
                    }
                    let mut saved_detached: Option<Vec<(String, SymId, GcId)>> = None;
                    if !self.readonly_hash_keys.is_empty() {
                        self.readonly_hash_keys.remove(&(id, self.heap.gen_of(id), k_ref.to_owned()));
                    }
                    if let Some(stash_pkg) = self.stash_hash_pkg(id) {
                        let child_pkg_opt = if let Some(sub_pkg) = k_ref.strip_suffix("::") {
                            Some(if stash_pkg == SymId::MAIN {
                                sub_pkg.to_owned()
                            } else {
                                format!("{}::{}", self.interner.resolve(stash_pkg), sub_pkg)
                            })
                        } else if k_ref == ":" {
                            Some(if stash_pkg == SymId::MAIN {
                                ":".to_owned()
                            } else {
                                format!("{}:", self.interner.resolve(stash_pkg))
                            })
                        } else {
                            None
                        };
                        if let Some(child_pkg_str) = child_pkg_opt {
                            for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                            for e in &mut self.scalar_ic4 { e.0 = SymId::EMPTY; }
                            let child_prefix = format!("{}::", child_pkg_str);
                            self.detach_stash_alias(&child_pkg_str);
                            let child_pkg = self.interner.intern(&child_pkg_str);
                            self.anonymized_stashes.insert(child_pkg);
                            let keys: Vec<(SymId, SymId)> = self
                                .stashes
                                .keys()
                                .copied()
                                .filter(|&(p, _)| {
                                    p == child_pkg || self.interner.resolve(p).starts_with(&child_prefix)
                                })
                                .collect();
                            let mut saved = Vec::new();
                            for k in keys {
                                if let Some(gid) = self.stashes.remove(&k) {
                                    let rel = if k.0 == child_pkg {
                                        String::new()
                                    } else {
                                        self.interner
                                            .resolve(k.0)
                                            .strip_prefix(&child_prefix)
                                            .unwrap_or("")
                                            .to_owned()
                                    };
                                    saved.push((rel, k.1, gid));
                                }
                            }
                            if !saved.is_empty() {
                                saved_detached = Some(saved);
                            }
                            self.pkg_gens.remove(&child_pkg);
                            self.bump_isa_epoch();
                        }
                        let sym = self.interner.intern(k_ref);
                        if let Some(old_gid) = self.stashes.remove(&(stash_pkg, sym)) {
                            for e in &mut self.container_ic4 { e.1 = SymId::EMPTY; }
                            for e in &mut self.scalar_ic4 { e.0 = SymId::EMPTY; }
                            // Bind any already-compiled direct `CallNamed` ops to `old_gid` so they stay bound
                            // even after `delete $stash::{sym}`, matching Perl 5 OP_GV symbol caching.
                            let has_code = matches!(self.heap.get(old_gid), Some(HeapObj::Glob(g)) if g.code.is_some());
                            if has_code {
                                let mut to_bind: Vec<(u32, usize)> = Vec::new();
                                for sub in &self.subs {
                                    let max_ip = match self.current_begin_pc {
                                        Some((bfid, bpc, _)) if sub.id == bfid => bpc,
                                        Some((_, _, begin_fid)) if sub.id > begin_fid => continue,
                                        _ => sub.ops.len(),
                                    };
                                    for (op_idx, op) in sub.ops[..max_ip].iter().enumerate() {
                                        if let Op::CallNamed { name: cn, pkg: cp, .. } = *op {
                                            if cp == stash_pkg && cn == sym {
                                                to_bind.push((sub.id, op_idx));
                                            }
                                        }
                                    }
                                }
                                for key in to_bind {
                                    if !self.deleted_call_bindings.contains_key(&key) {
                                        self.heap.retain_id(old_gid);
                                        self.deleted_call_bindings.insert(key, old_gid);
                                    }
                                }
                            }
                            self.heap.release_id(old_gid);
                            self.bump_isa_epoch();
                        }
                    }
                    let ret_val = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                        m.remove(k_ref).unwrap_or(Value::UNDEF)
                    } else {
                        Value::UNDEF
                    };
                    if !self.elem_ref_cells.is_empty() {
                        let khash = Self::pos_hash_key(k_ref);
                        let gen = self.heap.gen_of(id);
                        if let Some((lv_id, lv_gen)) = self.elem_ref_cells.remove(&(id, gen, khash)) {
                            self.detach_elem_ref_to_cell(lv_id, lv_gen, id, true, Some(k_ref), None, ret_val);
                        }
                    }
                    if let Some(saved) = saved_detached {
                        if let Some(ret_gid) = ret_val.as_heap().filter(|&gid| matches!(self.heap.get(gid), Some(HeapObj::Glob(_)))) {
                            if let Some(prev) = self.detached_stashes.insert(ret_gid, saved) {
                                for (_, _, g) in prev {
                                    self.heap.release_id(g);
                                }
                            }
                        } else {
                            for (_, _, g) in saved {
                                self.heap.release_id(g);
                            }
                        }
                    }
                    ret_val
                }
            } else if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                match self.call_tied_container_method(tie_obj, SymId::DELETE_METHOD, &[kv], Context::Scalar) {
                    Some(res) => res?,
                    None => Value::UNDEF,
                }
            } else {
                let mut idx = kv.to_i64(&self.heap);
                let mut is_last = false;
                let mut new_len = 0usize;
                let prev = if let Some(HeapObj::Array(a)) = self.heap.get_mut(id) {
                    if idx < 0 { idx += a.len() as i64; }
                    if idx >= 0 && (idx as usize) < a.len() {
                        let u = idx as usize;
                        if u + 1 == a.len() {
                            is_last = true;
                            let p = a.pop().unwrap_or(Value::UNDEF);
                            if !self.deleted_array_slots.is_empty() {
                                if let Some(slots) = self.deleted_array_slots.get(&id) {
                                    while let Some(&last_v) = a.last() {
                                        let tail_idx = a.len() - 1;
                                        if last_v.is_undef() && slots.contains(&tail_idx) {
                                            a.pop();
                                        } else {
                                            break;
                                        }
                                    }
                                }
                            }
                            new_len = a.len();
                            p
                        } else {
                            let p = a[u];
                            a[u] = Value::UNDEF;
                            self.deleted_array_slots.entry(id).or_default().insert(u);
                            p
                        }
                    } else {
                        Value::UNDEF
                    }
                } else {
                    Value::UNDEF
                };
                if !self.elem_ref_cells.is_empty() && idx >= 0 {
                    let gen = self.heap.gen_of(id);
                    if let Some((lv_id, lv_gen)) = self.elem_ref_cells.remove(&(id, gen, idx as u64)) {
                        self.detach_elem_ref_to_cell(lv_id, lv_gen, id, false, None, Some(idx), prev);
                    }
                }
                if is_last && !self.deleted_array_slots.is_empty() {
                    if let Some(slots) = self.deleted_array_slots.get_mut(&id) {
                        slots.retain(|&s| s < new_len);
                        if slots.is_empty() {
                            self.deleted_array_slots.remove(&id);
                        }
                    }
                }
                prev
            }
        } else {
            Value::UNDEF
        };
        if let Some(ov) = ov_opt { self.heap.release(ov); }
        self.set_reg_owned(base, dst, removed);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_slice_to_list_op(&mut self, base: usize, target: Reg, is_hash: bool) -> VmResult<()> {
        let tv = self.reg_at(base + target as usize);
        let indices = std::mem::take(&mut self.list_buf);
        let ov_opt = self.resolve_overload_container(tv, is_hash)?;
        let tgt = ov_opt.unwrap_or(tv);
        let raw_tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let tid = if is_hash {
            self.resolve_sym_hash_target(tgt, raw_tid)?
        } else {
            self.resolve_sym_array_target(tgt, raw_tid)?
        };
        if let Some(id) = tid {
            if is_hash {
                self.refresh_errno_hash_if_needed(id);
            }
            for idx_v in indices {
                if is_hash {
                    if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                        let item = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[idx_v], Context::Scalar) {
                            Some(res) => res?,
                            None => Value::UNDEF,
                        };
                        self.heap.release(idx_v);
                        self.list_buf.push(item);
                        continue;
                    }
                } else if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                    let mut idx = idx_v.to_i64(&self.heap);
                    let allow_neg = idx < 0 && self.tied_array_allows_negative_indices(tie_obj);
                    if idx < 0 && !allow_neg {
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                            let rv = res?;
                            let sz = rv.to_i64(&self.heap);
                            self.heap.release(rv);
                            if sz < 0 {
                                self.heap.release(idx_v);
                                if let Some(ov) = ov_opt { self.heap.release(ov); }
                                return Err(self.err_at("FETCHSIZE returned a negative value"));
                            }
                            idx += sz;
                        }
                    }
                    let item = if idx >= 0 || allow_neg {
                        let iv = Value::from_i64(idx, &mut self.heap);
                        let v = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[iv], Context::Scalar) {
                            Some(res) => res?,
                            None => Value::UNDEF,
                        };
                        self.heap.release(iv);
                        v
                    } else {
                        Value::UNDEF
                    };
                    self.heap.release(idx_v);
                    self.list_buf.push(item);
                    continue;
                }
                let item = if is_hash {
                    if idx_v.is_small_str() {
                        match self.heap.get(id) {
                            Some(HeapObj::Hash(m)) => m.get_by_val(idx_v, "").unwrap_or(Value::UNDEF),
                            _ => Value::UNDEF,
                        }
                    } else {
                        let k = idx_v.to_perl_string(&self.heap, &self.interner);
                        match self.heap.get(id) {
                            Some(HeapObj::Hash(m)) => m.get_str(&k).unwrap_or(Value::UNDEF),
                            _ => Value::UNDEF,
                        }
                    }
                } else {
                    let mut idx = idx_v.to_i64(&self.heap);
                    match self.heap.get(id) {
                        Some(HeapObj::Array(a)) => {
                            if idx < 0 { idx += a.len() as i64; }
                            if idx >= 0 { a.get(idx as usize).copied().unwrap_or(Value::UNDEF) } else { Value::UNDEF }
                        }
                        _ => Value::UNDEF,
                    }
                };
                self.heap.release(idx_v);
                self.heap.retain(item);
                self.list_buf.push(item);
            }
        } else {
            for idx_v in indices { self.heap.release(idx_v); }
        }
        if let Some(ov) = ov_opt { self.heap.release(ov); }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    pub fn exec_loop_ctl_non_local_op(
        &mut self,
        fidx: usize,
        fid: usize,
        ip: usize,
        stop_depth: usize,
        kind: u8,
        label: SymId,
    ) -> VmResult<bool> {
        // Compute runlevel barrier floor: stop crossing host-invoked callbacks
        // (sort/tie/overload/DESTROY), while still allowing eval frames to unwind.
        let mut min_fi = 0usize;
        for fi in (1..=fidx).rev() {
            let f = self.frame_at(fi);
            if f.return_to_host && !self.sub_at(f.func_id as usize).is_eval {
                min_fi = fi;
                break;
            }
        }
        let mut found: Option<(usize, u32)> = None;
        if kind == 3 {
            // Non-local `goto LABEL`: search label definitions across active frames within runlevel
            for fi in (min_fi..=fidx).rev() {
                let cf_fid = self.frame_at(fi).func_id as usize;
                let cf_ip = if fi == fidx { ip.saturating_sub(1) } else { self.frame_at(fi).ip.saturating_sub(1) } as u32;
                let table = &self.subs[cf_fid].loop_table;
                let mut enclosing: Option<(u32, u32)> = None;
                let mut first_match: Option<u32> = None;
                for entry in table.iter() {
                    if entry.label == label {
                        if first_match.is_none() {
                            first_match = Some(entry.redo_ip);
                        }
                        if cf_ip >= entry.start_ip && cf_ip < entry.end_ip {
                            let span = entry.end_ip - entry.start_ip;
                            if enclosing.is_none_or(|(best_span, _)| span < best_span) {
                                enclosing = Some((span, entry.redo_ip));
                            }
                        }
                    }
                }
                if let Some((_, tip)) = enclosing {
                    found = Some((fi, tip));
                    break;
                }
                if let Some(tip) = first_match {
                    found = Some((fi, tip));
                    break;
                }
            }
            if found.is_none() {
                if min_fi > 0 {
                    let outer_f = self.frame_at(min_fi - 1);
                    let outer_op = self.subs[outer_f.func_id as usize]
                        .ops
                        .get(outer_f.ip.saturating_sub(1))
                        .copied();
                    let is_sort = matches!(outer_op, Some(Op::SortList { .. }));
                    if is_sort {
                        let exists_outer = (0..min_fi).any(|fi| {
                            let cf_fid = self.frame_at(fi).func_id as usize;
                            self.subs[cf_fid].loop_table.iter().any(|e| e.label == label)
                        });
                        if exists_outer {
                            return Err(self.err_at("Can't \"goto\" out of a pseudo block"));
                        }
                    }
                }
                return Err(self.err_at_cur_parts("Can't find label ", self.interner.resolve(label), ""));
            }
        } else {
            for fi in (min_fi..=fidx).rev() {
                let cf_fid = self.frame_at(fi).func_id as usize;
                let cf_ip = if fi == fidx { ip.saturating_sub(1) } else { self.frame_at(fi).ip.saturating_sub(1) } as u32;
                let table = &self.subs[cf_fid].loop_table;
                let mut best_span = u32::MAX;
                for entry in table.iter() {
                    if cf_ip >= entry.start_ip
                        && cf_ip < entry.end_ip
                        && (label == SymId::EMPTY || entry.label == label)
                    {
                        let span = entry.end_ip - entry.start_ip;
                        if span < best_span {
                            best_span = span;
                            let target_ip = match kind {
                                0 => entry.break_ip,
                                1 => entry.next_ip,
                                _ => entry.redo_ip,
                            };
                            found = Some((fi, target_ip));
                        }
                    }
                }
                if found.is_some() {
                    break;
                }
            }
        }
        if let Some((target_fi, target_ip)) = found {
            if target_fi < stop_depth {
                return Err(format!("\x00LOOPCTL:{target_fi}:{target_ip}"));
            }
            if kind != 3 && target_fi < fidx && !self.sub_at(fid).is_eval {
                let warn_on = (self.frame_at(fidx).warnings_mask & warn_flags::EXITING) != 0
                    || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
                if warn_on {
                    let kw = match kind { 0 => "last", 1 => "next", _ => "redo" };
                    let msg = format!(
                        "Exiting subroutine via {} at {} line {}.\n",
                        kw,
                        self.current_file(),
                        self.current_line()
                    );
                    let _ = self.write_stderr(msg.as_bytes());
                }
            }
            let target_depth = target_fi + 1;
            while self.frames.len() > target_depth {
                self.pop_frame();
            }
            while let Some(tf_ref) = self.try_stack.last() {
                if tf_ref.frame_depth > target_depth {
                    self.try_stack.pop();
                } else if tf_ref.frame_depth == target_depth
                    && ((target_ip as usize) < tf_ref.push_ip || (target_ip as usize) >= tf_ref.catch_ip)
                {
                    let tf = self.try_stack.pop().unwrap();
                    self.unwind_eval_regs(&tf);
                    self.local_marks.truncate(tf.local_marks_len);
                    self.restore_locals_to(tf.local_undo_mark);
                } else {
                    break;
                }
            }
            self.frames[target_fi].ip = target_ip as usize;
            return Ok(true);
        }
        let kw = match kind { 0 => "last", 1 => "next", _ => "redo" };
        let msg = if label == SymId::EMPTY {
            self.err_at_cur_parts("Can't \"", kw, "\" outside a loop block")
        } else {
            format!("Label not found for \"{} {}\" at {} line {}.\n", kw, self.interner.resolve(label), self.current_file(), self.current_line())
        };
        Err(msg)
    }

    #[inline(never)]
    fn exec_fast_bless_op(&mut self, base: usize, dst: Reg, eff_ctx: Context) -> VmResult<()> {
        let r = self.list_buf[0];
        let p_opt = self.list_buf.get(1).copied();
        let Some(target) = r.as_blessable_or_target(&self.heap) else {
            for v in self.list_buf.drain(..) {
                self.heap.release(v);
            }
            return Err("Can't bless non-reference value".to_owned());
        };
        let pkg_sym = if let Some(p) = p_opt {
            if p.as_blessable_or_target(&self.heap).is_some() {
                for v in self.list_buf.drain(..) {
                    self.heap.release(v);
                }
                return Err(self.err_at("Attempt to bless into a reference"));
            }
            let ps = p.to_perl_string(&self.heap, &self.interner).into_owned();
            self.interner.intern(&ps)
        } else {
            self.current_package()
        };
        self.heap.set_blessed(target, Some(pkg_sym));
        self.heap.retain(r);
        for v in self.list_buf.drain(..) {
            self.heap.release(v);
        }
        if eff_ctx == Context::List {
            self.heap.retain(r);
            self.list_buf.push(r);
            self.list_written = true;
        }
        self.set_reg_owned(base, dst, r);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn resolve_unblessed_ref_method_pkg(&mut self, tid: GcId, method_name_str: &str) -> VmResult<SymId> {
        match self.heap.get(tid) {
            Some(HeapObj::Regex(_)) => Ok(self.interner.intern("Regexp")),
            Some(HeapObj::Io(_) | HeapObj::Glob(_)) => {
                let _ = crate::stdlib::require_module(self, "IO::File");
                Ok(self.interner.intern("IO::File"))
            }
            _ => Err(self.err_at_cur_parts("Can't call method \"", method_name_str, "\" on unblessed reference")),
        }
    }

    #[cold]
    #[inline(never)]
    fn resolve_nonref_method_pkg(&mut self, inv: Value, method: SymId, super_call: bool) -> SymId {
        if let Some(hid) = inv.deref_cell(&self.heap).as_heap().filter(|id| {
            matches!(self.heap.get(*id), Some(HeapObj::Io(_) | HeapObj::Glob(_)))
        }) {
            if let Some(p) = self.heap.blessed(hid) {
                return p;
            }
            let _ = crate::stdlib::require_module(self, "IO::File");
            return self.interner.intern("IO::File");
        }
        let s = inv.to_perl_string(&self.heap, &self.interner).into_owned();
        let norm = normalize_pkg_name(&s);
        let sym = self.interner.intern(norm);
        let cur_pkg = self.current_package();
        let has_io = matches!(s.as_str(), "STDIN" | "STDOUT" | "STDERR")
            || self.stashes.get(&(cur_pkg, sym)).and_then(|&gid| match self.heap.get(gid) { Some(HeapObj::Glob(g)) => g.io, _ => None }).is_some()
            || self.stashes.get(&(SymId::MAIN, sym)).and_then(|&gid| match self.heap.get(gid) { Some(HeapObj::Glob(g)) => g.io, _ => None }).is_some();
        if has_io && self.lookup_method(sym, method, super_call).is_none() {
            let _ = crate::stdlib::require_module(self, "IO::File");
            self.interner.intern("IO::File")
        } else {
            sym
        }
    }

    #[cold]
    #[inline(never)]
    fn exec_next_method_op(
        &mut self,
        fidx: usize,
        base: usize,
        dst: Reg,
        inv: Value,
        method: SymId,
        eff_ctx: Context,
    ) -> VmResult<()> {
        let method_name_str = self.interner.resolve(method).to_owned();
        let next_can = method_name_str == "next::can";
        let next_pkg_method: Option<(String, bool)> =
            if let Some(rest) = method_name_str.strip_prefix("NEXT::ACTUAL::") {
                Some((rest.to_owned(), true))
            } else if let Some(rest) = method_name_str.strip_prefix("NEXT::") {
                Some((rest.to_owned(), false))
            } else {
                None
            };
        let is_maybe = method == self.maybe_next_method_sym || matches!(next_pkg_method, Some((_, false)));
        let inv_pkg_calc = inv
            .as_blessable_or_target(&self.heap)
            .and_then(|id| self.heap.blessed(id))
            .unwrap_or_else(|| {
                let s = inv.to_perl_string(&self.heap, &self.interner).into_owned();
                self.interner.intern(&s)
            });
        let mut anon_method_error = false;
        let mctx = if let Some((ref target_m, _)) = next_pkg_method {
            let target_sym = self.interner.intern(target_m);
            let cur_owner = self.frames.iter().rev().find_map(|fr| fr.method_ctx.map(|(_, _, o)| o))
                .unwrap_or(self.frame_at(fidx).package);
            Some((inv_pkg_calc, target_sym, cur_owner))
        } else {
            let mut found_ctx = None;
            for fr in self.frames.iter().rev() {
                let sub = &self.subs[fr.func_id as usize];
                if sub.name == SymId::EMPTY {
                    if fr.method_ctx.is_some() {
                        anon_method_error = true;
                        break;
                    }
                    continue;
                }
                if sub.name == SymId::MAIN {
                    continue;
                }
                let owner = fr.method_ctx.map(|(_, _, o)| o).unwrap_or(sub.package);
                found_ctx = Some((inv_pkg_calc, sub.name, owner));
                break;
            }
            found_ctx
        };
        if anon_method_error || (next_pkg_method.is_none() && mctx.is_none()) {
            if is_maybe || next_can {
                for a in self.list_buf.drain(..) { self.heap.release(a); }
                self.set_reg_owned(base, dst, Value::UNDEF);
                return Ok(());
            }
            return Err("No next::method context active (anonymous subroutine)\n".to_owned());
        }
        if let Some((inv_pkg, cur_method, cur_owner)) = mctx {
            let mro = if next_pkg_method.is_some() {
                self.linear_isa(inv_pkg)
            } else {
                self.linear_isa_c3(inv_pkg)
            };
            let start_pos = mro.iter().position(|&c| c == cur_owner).map(|p| p + 1).unwrap_or(mro.len());
            let mut next_found: Option<(SubEntry, SymId, Value)> = None;
            for &cls in &mro[start_pos..] {
                if let Some(cv) = self.find_sub_in_pkg(cls, cur_method) {
                    if let Some(e) = self.sub_entry_from_value(cv) {
                        next_found = Some((e, cls, cv));
                        break;
                    }
                }
            }
            if next_can {
                for a in self.list_buf.drain(..) { self.heap.release(a); }
                if let Some((_, _, cv)) = next_found {
                    self.heap.retain(cv);
                    self.set_reg_owned(base, dst, cv);
                } else {
                    self.set_reg_owned(base, dst, Value::UNDEF);
                }
                return Ok(());
            }
            if let Some((entry, next_owner, _)) = next_found {
                self.list_written = false;
                match entry {
                    SubEntry::Perl { func_id: fid_c, upvalues } => {
                        for &u in &upvalues {
                            self.heap.retain_id(u);
                        }
                        if eff_ctx != Context::List {
                            self.push_frame_from_list_buf(fid_c, Some(inv), upvalues, Some(dst), eff_ctx)?;
                            if let Some(top) = self.frames.last_mut() {
                                top.method_ctx = Some((inv_pkg, cur_method, next_owner));
                            }
                            return Ok(());
                        }
                        let mut args = std::mem::take(&mut self.list_buf);
                        self.heap.retain(inv);
                        args.insert(0, inv);
                        let res = self.exec_method_func(
                            fid_c,
                            args,
                            upvalues,
                            eff_ctx,
                            Some((inv_pkg, cur_method, next_owner)),
                        )?;
                        self.set_reg_owned(base, dst, res);
                    }
                    SubEntry::Native(f) => {
                        let mut args = std::mem::take(&mut self.list_buf);
                        self.heap.retain(inv);
                        args.insert(0, inv);
                        let r = self.invoke_native_sub(f, &args, eff_ctx);
                        for a in args { self.heap.release(a); }
                        let v = r?;
                        if eff_ctx == Context::List && !self.list_written {
                            for old in self.list_buf.drain(..) { self.heap.release(old); }
                            self.heap.retain(v);
                            self.list_buf.push(v);
                        }
                        self.set_reg_owned(base, dst, v);
                    }
                    SubEntry::Constant(v) => {
                        for a in self.list_buf.drain(..) { self.heap.release(a); }
                        self.heap.retain(v);
                        self.set_reg_owned(base, dst, v);
                    }
                    SubEntry::ConstantList(vals) => {
                        for a in self.list_buf.drain(..) { self.heap.release(a); }
                        if eff_ctx == Context::List {
                            for &v in &vals {
                                self.heap.retain(v);
                                self.list_buf.push(v);
                            }
                            self.list_written = true;
                        }
                        let last = vals.last().copied().unwrap_or(Value::UNDEF);
                        self.heap.retain(last);
                        self.set_reg_owned(base, dst, last);
                    }
                }
                return Ok(());
            }
            if is_maybe {
                for a in self.list_buf.drain(..) { self.heap.release(a); }
                self.set_reg_owned(base, dst, Value::UNDEF);
                return Ok(());
            }
            return Err(format!(
                "No next::method '{}' found for {}\n",
                self.interner.resolve(cur_method),
                self.interner.resolve(inv_pkg)
            ));
        } else if is_maybe {
            for a in self.list_buf.drain(..) { self.heap.release(a); }
            self.set_reg_owned(base, dst, Value::UNDEF);
            return Ok(());
        } else {
            return Err("No next::method context active\n".to_owned());
        }
    }

    #[cold]
    #[inline(never)]
    fn exec_call_method_op(
        &mut self,
        fidx: usize,
        ip: usize,
        base: usize,
        dst: Reg,
        invocant: Reg,
        method: SymId,
        super_call: bool,
        ctx: Context,
    ) -> VmResult<()> {
        let inv = self.reg_at(base + invocant as usize);
        let eff_ctx = self.effective_call_ctx(fidx, ip, dst, ctx);
        if !super_call {
            let mname = self.interner.resolve(method);
            if method == self.next_method_sym
                || method == self.maybe_next_method_sym
                || mname == "next::can"
                || mname.starts_with("NEXT::")
            {
                return self.exec_next_method_op(fidx, base, dst, inv, method, eff_ctx);
            }
        }
        let pkg = if let Some(tid) = inv.as_blessable_or_target(&self.heap) {
            if let Some(p) = self.heap.blessed(tid) {
                p
            } else {
                let mname = self.interner.resolve(method).to_owned();
                self.resolve_unblessed_ref_method_pkg(tid, &mname)?
            }
        } else {
            self.resolve_nonref_method_pkg(inv, method, super_call)
        };
        let qualified_parts = if !super_call {
            let mname = self.interner.resolve(method);
            if let Some(pos) = mname.rfind("::") {
                let qpkg = if pos == 0 { "main".to_owned() } else { mname[..pos].to_owned() };
                let qm = mname[pos + 2..].to_owned();
                Some((self.interner.intern(&qpkg), self.interner.intern(&qm)))
            } else {
                None
            }
        } else {
            None
        };
        if !super_call && qualified_parts.is_none() && eff_ctx != Context::List && self.method_ic16_epoch == self.isa_epoch {
            let slot_idx = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
            let (cp, cm, hit_fid, owner_pkg, hit_cid) = self.method_ic16[slot_idx];
            if cp == pkg && cm == method && hit_fid != u32::MAX {
                self.list_written = false;
                let upvals = if hit_cid == GcId(0) {
                    Vec::new()
                } else if let Some(HeapObj::Closure { upvalues, .. }) = self.heap.get(hit_cid) {
                    let uptr = upvalues.as_ptr();
                    let ulen = upvalues.len();
                    let slice = unsafe { std::slice::from_raw_parts(uptr, ulen) };
                    for &u in slice {
                        self.heap.retain_id(u);
                    }
                    self.take_upval_vec(slice)
                } else {
                    Vec::new()
                };
                self.push_frame_from_list_buf(hit_fid, Some(inv), upvals, Some(dst), eff_ctx)?;
                if let Some(top) = self.frames.last_mut() {
                    top.method_ctx = Some((pkg, method, owner_pkg));
                }
                return Ok(());
            }
        }
        let (lookup_pkg, eff_method) = if let Some((qp, qm)) = qualified_parts {
            (qp, qm)
        } else if super_call {
            (self.frame_at(fidx).package, method)
        } else {
            (pkg, method)
        };
        let found = self.lookup_method(lookup_pkg, eff_method, super_call).or_else(|| {
            if !super_call && self.interner.resolve(lookup_pkg) == "PerlIO::Layer" {
                let _ = crate::stdlib::load_module(self, "PerlIO", false, None, SymId::MAIN);
                self.lookup_method(lookup_pkg, eff_method, false)
            } else {
                None
            }
        });
        let Some((entry, is_autoload, owner_pkg)) = found else {
            let mstr = self.interner.resolve(eff_method);
            if matches!(mstr, "import" | "unimport") {
                for v in self.list_buf.drain(..) {
                    self.heap.release(v);
                }
                self.list_written = ctx == Context::List;
                self.set_reg_owned(base, dst, Value::UNDEF);
                return Ok(());
            }
            if self.interner.resolve(pkg) == "__ANON__" {
                return Err(self.err_at("Can't use anonymous symbol table for method lookup"));
            }
            return Err(self.format_missing_method_err(lookup_pkg, eff_method));
        };
        if is_autoload {
            let full = format!("{}::{}", self.interner.resolve(pkg), self.interner.resolve(method));
            let sv = self.heap.alloc_str(full);
            self.set_global_scalar(owner_pkg, SymId::AUTOLOAD, sv);
            self.heap.release(sv);
        }
        self.list_written = false;
        match entry {
            SubEntry::Perl { func_id: fid_c, upvalues } => {
                for &u in &upvalues {
                    self.heap.retain_id(u);
                }
                if !is_autoload && eff_ctx != Context::List {
                    self.push_frame_from_list_buf(fid_c, Some(inv), upvalues, Some(dst), eff_ctx)?;
                    if let Some(top) = self.frames.last_mut() {
                        top.method_ctx = Some((pkg, method, owner_pkg));
                    }
                    return Ok(());
                }
                let mut args = std::mem::take(&mut self.list_buf);
                self.heap.retain(inv);
                args.insert(0, inv);
                let res = self.exec_method_func(
                    fid_c,
                    args,
                    upvalues,
                    eff_ctx,
                    Some((pkg, method, owner_pkg)),
                )?;
                self.set_reg_owned(base, dst, res);
            }
            SubEntry::Native(f) => {
                let mut args = std::mem::take(&mut self.list_buf);
                self.heap.retain(inv);
                args.insert(0, inv);
                let r = self.invoke_native_sub(f, &args, eff_ctx);
                for a in args { self.heap.release(a); }
                let v = r?;
                if eff_ctx == Context::List && !self.list_written {
                    for old in self.list_buf.drain(..) { self.heap.release(old); }
                    self.heap.retain(v);
                    self.list_buf.push(v);
                }
                self.set_reg_owned(base, dst, v);
            }
            SubEntry::Constant(v) => {
                for a in self.list_buf.drain(..) { self.heap.release(a); }
                self.heap.retain(v);
                self.set_reg_owned(base, dst, v);
            }
            SubEntry::ConstantList(vals) => {
                for a in self.list_buf.drain(..) { self.heap.release(a); }
                if eff_ctx == Context::List {
                    for &v in &vals {
                        self.heap.retain(v);
                        self.list_buf.push(v);
                    }
                    self.list_written = true;
                }
                let last = vals.last().copied().unwrap_or(Value::UNDEF);
                self.heap.retain(last);
                self.set_reg_owned(base, dst, last);
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_call_method_dyn_op(
        &mut self,
        fidx: usize,
        ip: usize,
        base: usize,
        dst: Reg,
        invocant: Reg,
        method_reg: Reg,
        ctx: Context,
    ) -> VmResult<()> {
        let inv = self.reg_at(base + invocant as usize);
        let eff_ctx = self.effective_call_ctx(fidx, ip, dst, ctx);
        let mval = self.reg_at(base + method_reg as usize);
        // Direct coderef method call: `$obj->$code(@args)`
        if let Some(cid) = mval.as_ref_target(&self.heap).or_else(|| mval.as_heap()) {
            if matches!(self.heap.get(cid), Some(HeapObj::Closure { .. })) {
                let mut args = std::mem::take(&mut self.list_buf);
                self.heap.retain(inv);
                args.insert(0, inv);
                self.heap.retain(mval);
                let res = self.call_value(mval, args, eff_ctx);
                self.heap.release(mval);
                let v = res?;
                self.set_reg_owned(base, dst, v);
                return Ok(());
            }
        }
        let mname = mval
            .to_perl_string(&self.heap, &self.interner)
            .into_owned();
        let method = self.interner.intern(&mname);
        let pkg = if let Some(tid) = inv.as_blessable_or_target(&self.heap) {
            match self.heap.blessed(tid) {
                Some(p) => p,
                None if matches!(self.heap.get(tid), Some(HeapObj::Regex(_))) => {
                    self.interner.intern("Regexp")
                }
                None => return Err(self.err_at_cur_parts("Can't call method \"", &mname, "\" on unblessed reference")),
            }
        } else {
            let s = inv.to_perl_string(&self.heap, &self.interner).into_owned();
            self.interner.intern(normalize_pkg_name(&s))
        };
        let Some((entry, is_autoload, owner_pkg)) = self.lookup_method(pkg, method, false) else {
            if matches!(mname.as_str(), "import" | "unimport") {
                for v in self.list_buf.drain(..) {
                    self.heap.release(v);
                }
                self.list_written = ctx == Context::List;
                self.set_reg_owned(base, dst, Value::UNDEF);
                return Ok(());
            }
            if self.interner.resolve(pkg) == "__ANON__" {
                return Err(self.err_at("Can't use anonymous symbol table for method lookup"));
            }
            return Err(self.format_missing_method_err(pkg, method));
        };
        if is_autoload {
            let full = format!("{}::{}", self.interner.resolve(pkg), mname);
            let sv = self.heap.alloc_str(full);
            self.set_global_scalar(owner_pkg, SymId::AUTOLOAD, sv);
            self.heap.release(sv);
        }
        let mut args = std::mem::take(&mut self.list_buf);
        self.heap.retain(inv);
        args.insert(0, inv);
        self.list_written = false;
        match entry {
            SubEntry::Perl { func_id: fid_c, upvalues } => {
                for &u in &upvalues {
                    self.heap.retain_id(u);
                }
                if !is_autoload && eff_ctx != Context::List {
                    self.push_frame(fid_c, args, upvalues, Some(dst), eff_ctx, false)?;
                    if let Some(top) = self.frames.last_mut() {
                        top.method_ctx = Some((pkg, method, owner_pkg));
                    }
                    return Ok(());
                }
                let res = self.exec_method_func(
                    fid_c,
                    args,
                    upvalues,
                    eff_ctx,
                    Some((pkg, method, owner_pkg)),
                )?;
                self.set_reg_owned(base, dst, res);
            }
            SubEntry::Native(f) => {
                let r = self.invoke_native_sub(f, &args, eff_ctx);
                for a in args { self.heap.release(a); }
                let v = r?;
                if eff_ctx == Context::List && !self.list_written {
                    for old in self.list_buf.drain(..) { self.heap.release(old); }
                    self.heap.retain(v);
                    self.list_buf.push(v);
                }
                self.set_reg_owned(base, dst, v);
            }
            SubEntry::Constant(v) => {
                for a in args { self.heap.release(a); }
                self.heap.retain(v);
                self.set_reg_owned(base, dst, v);
            }
            SubEntry::ConstantList(vals) => {
                for a in args { self.heap.release(a); }
                if eff_ctx == Context::List {
                    for &v in &vals {
                        self.heap.retain(v);
                        self.list_buf.push(v);
                    }
                    self.list_written = true;
                }
                let last = vals.last().copied().unwrap_or(Value::UNDEF);
                self.heap.retain(last);
                self.set_reg_owned(base, dst, last);
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_goto_sub_op(&mut self, fidx: usize, fid: usize, ip: usize, base: usize, target_reg: Reg) -> VmResult<Option<Value>> {
        let tv = self.reg_at(base + target_reg as usize);
        let mut entry_opt = self.sub_entry_from_value(tv);
        let mut next_method_ctx_override: Option<(SymId, SymId, SymId)> = None;
        let mut attempted_sub: Option<String> = None;
        if entry_opt.is_none() {
            let cur_ip = ip.saturating_sub(1);
            if tv.is_undef() && cur_ip > 0 {
                if let Op::LoadGlobal { dst, sigil: GlobalSigil::Code, pkg, name } = self.sub_at(fid).ops[cur_ip - 1] {
                    if dst == target_reg {
                        attempted_sub = Some(format!(
                            "{}::{}",
                            self.interner.resolve(pkg),
                            self.interner.resolve(name)
                        ));
                        let pstr = self.interner.resolve(pkg);
                        let nstr = self.interner.resolve(name);
                        let next_kind = match (pstr, nstr) {
                            ("next", "method") => Some((false, false)),
                            ("maybe::next", "method") => Some((true, false)),
                            ("next", "can") => Some((false, true)),
                            _ => None,
                        };
                        if let Some((is_maybe, is_can)) = next_kind {
                            let inv = {
                                let fr = &self.frames[fidx];
                                if let Some(aid) = fr.args_id {
                                    match self.heap.get(aid) {
                                        Some(HeapObj::Array(a)) => a.first().copied().unwrap_or(Value::UNDEF),
                                        _ => Value::UNDEF,
                                    }
                                } else if fr.arg_len > 0 {
                                    self.arg_stack[fr.arg_base]
                                } else {
                                    Value::UNDEF
                                }
                            };
                            let inv_pkg = inv
                                .as_blessable_or_target(&self.heap)
                                .and_then(|id| self.heap.blessed(id))
                                .unwrap_or_else(|| {
                                    let s = inv.to_perl_string(&self.heap, &self.interner).into_owned();
                                    self.interner.intern(&s)
                                });
                            let mut found_caller = None;
                            for fr in self.frames[..fidx].iter().rev() {
                                let sub = &self.subs[fr.func_id as usize];
                                if sub.name == SymId::EMPTY || sub.name == SymId::MAIN {
                                    continue;
                                }
                                let owner = fr.method_ctx.map(|(_, _, o)| o).unwrap_or(sub.package);
                                found_caller = Some((sub.name, owner));
                                break;
                            }
                            if let Some((cur_method, cur_owner)) = found_caller {
                                let mro = self.linear_isa_c3(inv_pkg);
                                let start_pos = mro.iter().position(|&c| c == cur_owner).map(|p| p + 1).unwrap_or(mro.len());
                                let mut next_found: Option<(SubEntry, SymId, Value)> = None;
                                for &cls in &mro[start_pos..] {
                                    if let Some(cv) = self.find_sub_in_pkg(cls, cur_method) {
                                        if let Some(e) = self.sub_entry_from_value(cv) {
                                            next_found = Some((e, cls, cv));
                                            break;
                                        }
                                    }
                                }
                                if is_can {
                                    if let Some((_, _, cv)) = next_found {
                                        entry_opt = Some(SubEntry::Constant(cv));
                                    } else {
                                        entry_opt = Some(SubEntry::Constant(Value::UNDEF));
                                    }
                                } else if let Some((e, next_owner, _)) = next_found {
                                    next_method_ctx_override = Some((inv_pkg, cur_method, next_owner));
                                    entry_opt = Some(e);
                                } else if is_maybe {
                                    entry_opt = Some(SubEntry::Constant(Value::UNDEF));
                                } else {
                                    return Err(format!(
                                        "No next::method '{}' found for {}\n",
                                        self.interner.resolve(cur_method),
                                        self.interner.resolve(inv_pkg)
                                    ));
                                }
                            } else if is_maybe || is_can {
                                entry_opt = Some(SubEntry::Constant(Value::UNDEF));
                            } else {
                                return Err("No next::method context active\n".to_owned());
                            }
                        } else if let Some(cv) = self.find_sub_in_pkg(SymId::MAIN, name) {
                            entry_opt = self.sub_entry_from_value(cv);
                        } else if let Some(al) = self.find_sub_in_pkg(pkg, SymId::AUTOLOAD).or_else(|| self.find_sub_in_pkg(SymId::MAIN, SymId::AUTOLOAD)) {
                            let full = format!("{}::{}", self.interner.resolve(pkg), self.interner.resolve(name));
                            let sv = self.heap.alloc_str(full);
                            let al_pkg = if self.find_sub_in_pkg(pkg, SymId::AUTOLOAD).is_some() { pkg } else { SymId::MAIN };
                            self.set_global_scalar(al_pkg, SymId::AUTOLOAD, sv);
                            self.heap.release(sv);
                            entry_opt = self.sub_entry_from_value(al);
                        }
                    }
                }
            } else if !tv.is_undef() {
                let name_s = tv.to_perl_string(&self.heap, &self.interner).into_owned();
                let cur_pkg = self.frame_at(fidx).package;
                let (spkg, ssym) = if let Some(pos) = name_s.rfind("::") {
                    let p = &name_s[..pos];
                    let s = &name_s[pos + 2..];
                    (if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) }, self.interner.intern(s))
                } else {
                    (cur_pkg, self.interner.intern(&name_s))
                };
                attempted_sub = Some(format!(
                    "{}::{}",
                    self.interner.resolve(spkg),
                    self.interner.resolve(ssym)
                ));
                if let Some(cv) = self.find_sub_in_pkg(spkg, ssym).or_else(|| self.find_sub_in_pkg(SymId::MAIN, ssym)) {
                    entry_opt = self.sub_entry_from_value(cv);
                }
            }
        }
        let Some(entry) = entry_opt else {
            if let Some(full) = attempted_sub {
                return Err(format!(
                    "Goto undefined subroutine &{} at {} line {}.\n",
                    full,
                    self.current_file(),
                    self.current_line()
                ));
            }
            return Err("Undefined subroutine called in goto\n".to_owned());
        };
        match entry {
            SubEntry::Perl { func_id: new_fid, upvalues: new_upvals } => {
                let f = &self.frames[fidx];
                let frame_depth = fidx + 1;
                let local_undo_mark = f.local_undo_mark;
                let local_marks_len = f.local_marks_len;
                let frame_base = f.base_reg;
                while self.try_stack.last().map(|t| t.frame_depth >= frame_depth).unwrap_or(false) {
                    self.try_stack.pop();
                }
                self.local_marks.truncate(local_marks_len);
                if self.local_undo.len() > local_undo_mark {
                    self.restore_locals_to(local_undo_mark);
                }
                for i in frame_base..self.regs.len() {
                    let v = self.regs[i];
                    if v.is_heap() {
                        self.regs[i] = Value::UNDEF;
                        self.heap.release(v);
                    }
                }
                self.regs.truncate(frame_base);
                for &u in &new_upvals {
                    self.heap.retain_id(u);
                }
                let new_regs = self.sub_at(new_fid as usize).num_regs as usize;
                self.regs.resize(frame_base + new_regs.max(1), Value::UNDEF);
                let old_upvals = std::mem::replace(&mut self.frames[fidx].upvalues, new_upvals);
                if let Some(mctx) = next_method_ctx_override {
                    self.frames[fidx].method_ctx = Some(mctx);
                }
                for u in old_upvals {
                    self.heap.release_id(u);
                }
                if !self.pos_map.is_empty() {
                    self.pos_map.retain_alive(frame_base, &self.heap);
                }
                let sub = &self.subs[new_fid as usize];
                let pkg = sub.package;
                let wmask = if sub.uses_warnings { sub.warnings_mask } else { warn_flags::NONE };
                let fr = &mut self.frames[fidx];
                fr.func_id = new_fid;
                fr.ip = 0;
                fr.package = pkg;
                fr.warnings_mask = wmask;
                if !self.heap.pending_destroys.is_empty() {
                    self.drain_destroys();
                }
                Ok(None)
            }
            SubEntry::Native(f) => {
                let args: Vec<Value> = if let Some(aid) = self.frame_at(fidx).args_id {
                    let items = match self.heap.get(aid) {
                        Some(HeapObj::Array(a)) => a.clone(),
                        _ => Vec::new(),
                    };
                    for &x in &items {
                        self.heap.retain(x);
                    }
                    items
                } else {
                    let fr = &self.frames[fidx];
                    let items = self.arg_stack[fr.arg_base..fr.arg_base + fr.arg_len].to_vec();
                    for &x in &items {
                        self.heap.retain(x);
                    }
                    items
                };
                let call_ctx = self.frames[fidx].call_ctx;
                self.list_written = false;
                let r = self.invoke_native_sub(f, &args, call_ctx);
                for a in args {
                    self.heap.release(a);
                }
                let val = r?;
                if call_ctx == Context::List && !self.list_written {
                    for old in self.list_buf.drain(..) {
                        self.heap.release(old);
                    }
                    self.heap.retain(val);
                    self.list_buf.push(val);
                    self.list_written = true;
                }
                let popped = self.pop_frame();
                if popped.return_to_host {
                    return Ok(Some(val));
                }
                if let Some(dr) = popped.dst_reg {
                    let caller_base = self.frames.last().unwrap().base_reg;
                    self.set_reg_owned(caller_base, dr, val);
                } else {
                    self.heap.release(val);
                }
                Ok(None)
            }
            SubEntry::Constant(v) => {
                let call_ctx = self.frames[fidx].call_ctx;
                self.heap.retain(v);
                if call_ctx == Context::List {
                    for old in self.list_buf.drain(..) {
                        self.heap.release(old);
                    }
                    self.heap.retain(v);
                    self.list_buf.push(v);
                    self.list_written = true;
                }
                let popped = self.pop_frame();
                if popped.return_to_host {
                    return Ok(Some(v));
                }
                if let Some(dr) = popped.dst_reg {
                    let caller_base = self.frames.last().unwrap().base_reg;
                    self.set_reg_owned(caller_base, dr, v);
                } else {
                    self.heap.release(v);
                }
                Ok(None)
            }
            SubEntry::ConstantList(vals) => {
                let call_ctx = self.frames[fidx].call_ctx;
                if call_ctx == Context::List {
                    for old in self.list_buf.drain(..) {
                        self.heap.release(old);
                    }
                    for &v in &vals {
                        self.heap.retain(v);
                        self.list_buf.push(v);
                    }
                    self.list_written = true;
                }
                let last = vals.last().copied().unwrap_or(Value::UNDEF);
                self.heap.retain(last);
                let popped = self.pop_frame();
                if popped.return_to_host {
                    return Ok(Some(last));
                }
                if let Some(dr) = popped.dst_reg {
                    let caller_base = self.frames.last().unwrap().base_reg;
                    self.set_reg_owned(caller_base, dr, last);
                } else {
                    self.heap.release(last);
                }
                Ok(None)
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn exec_match_regex_dyn_op(
        &mut self,
        fidx: usize,
        fid: usize,
        ip: usize,
        base: usize,
        dst: Reg,
        target: Reg,
        pat_reg: Reg,
        flags_str: u32,
        negated: bool,
        ctx: Context,
    ) -> VmResult<()> {
        let rx = self.resolve_dyn_regex(fid, ip, base, pat_reg, flags_str)?;
        if !self.local_marks.is_empty() {
            self.save_match_state_for_scope();
        }
        if rx.flags.match_once {
            let cur_pkg = self.frame_at(fidx).package;
            let cur_ip = ip.saturating_sub(1);
            if self.match_once_fired.contains(&(cur_pkg, fid, cur_ip)) {
                if rx.flags.global && !rx.flags.keep_pos {
                    let tv = self.reg_at(base + target as usize);
                    let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv);
                    self.pos_map.remove(&pkey);
                    self.last_match_pos = 0;
                }
                if ctx == Context::List {
                    for old in self.list_buf.drain(..) {
                        self.heap.release(old);
                    }
                    self.list_written = true;
                }
                let rv = if negated { Value::ONE } else { self.heap.alloc_str_val("") };
                self.set_reg_owned(base, dst, rv);
                return Ok(());
            }
        }
        let tv = self.reg_at(base + target as usize);
        let pos_info = if rx.flags.global || rx.flags.keep_pos || !self.pos_map.is_empty() {
            let cur_ip = ip.saturating_sub(1);
            let k = self.resolve_pos_key(fidx, cur_ip, target, tv);
            let sig = self.val_pos_sig(tv);
            Some((k, sig))
        } else {
            None
        };
        let text_owned: Option<String> = if !self.overloads.is_empty() && self.is_overloaded(tv) {
            Some(self.overload_to_perl_string(tv)?)
        } else if ctx != Context::List && (tv.is_small_str() || matches!(tv.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)))) {
            None
        } else {
            Some(tv.to_perl_string(&self.heap, &self.interner).into_owned())
        };
        let res = if let Some(ref text) = text_owned {
            self.exec_match(&rx, text, negated, ctx, pos_info)
        } else {
            let known_ascii = tv.as_heap().and_then(|id| self.heap.str_is_ascii(id));
            let mut sstr_buf = [0u8; 8];
            let text_ref: &str = if let Some((b, l)) = tv.as_small_str() {
                sstr_buf[..l].copy_from_slice(&b[..l]);
                unsafe { std::str::from_utf8_unchecked(&sstr_buf[..l]) }
            } else if let Some(id) = tv.as_heap() {
                match self.heap.get(id) {
                    Some(HeapObj::Str(s)) => s.as_str(),
                    _ => unreachable!(),
                }
            } else {
                unreachable!()
            };
            let (matched, info_opt) = exec_match_scalar_borrowed(
                &rx,
                text_ref,
                pos_info,
                self.uses_match_vars,
                &mut self.last_captures,
                &mut self.last_match_pos,
                &mut self.pos_map,
                &mut self.bytes_capture_locs,
                known_ascii,
            );
            if let Some(info) = info_opt {
                self.apply_match_info_val(Some(tv), info);
            }
            if matched ^ negated {
                Value::ONE
            } else {
                self.heap.alloc_str_val("")
            }
        };
        if rx.flags.match_once {
            let matched_hit = res.is_truthy(&self.heap) ^ negated;
            if matched_hit {
                let cur_pkg = self.frame_at(fidx).package;
                let cur_ip = ip.saturating_sub(1);
                self.match_once_fired.insert((cur_pkg, fid, cur_ip));
            }
        }
        self.set_reg_owned(base, dst, res);
        Ok(())
    }

    #[inline(never)]
    fn exec_readline_op(&mut self, base: usize, dst: Reg, fh_reg: Reg, ctx: Context) -> VmResult<()> {
        self.ascii_str_cache = None;
        let irs_val = self.heap.cell_get(self.irs_cell);
        let is_default_nl = irs_val == Value::from_small_str("\n").unwrap();
        if fh_reg == u16::MAX && is_default_nl && ctx != Context::List {
            let existing_id = self.reg_at(base + dst as usize)
                .as_heap()
                .filter(|&id| self.heap.rc_of(id) == 1 && matches!(self.heap.get(id), Some(HeapObj::Str(_))));
            if let Some(sid) = existing_id {
                let mut tmp = String::new();
                if let Some(HeapObj::Str(ref mut s)) = self.heap.get_mut(sid) {
                    std::mem::swap(s, &mut tmp);
                }
                let got = self.read_argv_line_into(&mut tmp);
                if let Some(HeapObj::Str(ref mut s)) = self.heap.get_mut(sid) {
                    std::mem::swap(s, &mut tmp);
                }
                if got {
                    return Ok(());
                } else {
                    if self.heap.cell_get(self.lineno_cell).is_undef() {
                        self.heap.cell_set(self.lineno_cell, Value::ZERO);
                    }
                    self.set_reg_owned(base, dst, Value::UNDEF);
                    return Ok(());
                }
            }
            let mut line = self.heap.take_scratch_str();
            let v = if self.read_argv_line_into(&mut line) {
                self.heap.alloc_str(line)
            } else {
                if self.heap.cell_get(self.lineno_cell).is_undef() {
                    self.heap.cell_set(self.lineno_cell, Value::ZERO);
                }
                Value::UNDEF
            };
            self.set_reg_owned(base, dst, v);
            return Ok(());
        }
        let fixed_bytes: Option<usize> = if is_default_nl {
            None
        } else {
            irs_val.as_ref_target(&self.heap).and_then(|cid| {
                let inner = self.heap.cell_get(cid);
                let n = inner.to_i64(&self.heap);
                if n > 0 { Some(n as usize) } else { None }
            })
        };
        let irs = if is_default_nl {
            Some("\n".to_owned())
        } else if fixed_bytes.is_some() {
            None
        } else if irs_val.is_defined(&self.heap) {
            Some(irs_val.to_perl_string(&self.heap, &self.interner).into_owned())
        } else {
            None
        };
        if fh_reg == u16::MAX || fh_reg == u16::MAX - 1 {
            let double_diamond = fh_reg == u16::MAX - 1;
            if ctx == Context::List {
                let mut lines = Vec::new();
                while let Some(l) = self.read_argv_record_mode(irs.as_deref(), double_diamond) {
                    lines.push(self.heap.alloc_str(l));
                }
                let n = lines.len() as i64;
                self.list_buf = lines;
                self.set_reg_owned(base, dst, Value::from_i48_unchecked(n));
            } else {
                if !double_diamond && irs.as_deref() == Some("\n") && fixed_bytes.is_none() {
                    let existing_id = self.reg_at(base + dst as usize)
                        .as_heap()
                        .filter(|&id| self.heap.rc_of(id) == 1 && matches!(self.heap.get(id), Some(HeapObj::Str(_))));
                    if let Some(sid) = existing_id {
                        let mut tmp = String::new();
                        if let Some(HeapObj::Str(ref mut s)) = self.heap.get_mut(sid) {
                            std::mem::swap(s, &mut tmp);
                        }
                        let got = self.read_argv_line_into(&mut tmp);
                        if let Some(HeapObj::Str(ref mut s)) = self.heap.get_mut(sid) {
                            std::mem::swap(s, &mut tmp);
                        }
                        if got {
                            return Ok(());
                        } else {
                            self.set_reg_owned(base, dst, Value::UNDEF);
                            return Ok(());
                        }
                    }
                    let mut line = String::with_capacity(64);
                    let v = if self.read_argv_line_into(&mut line) {
                        self.heap.alloc_str(line)
                    } else {
                        Value::UNDEF
                    };
                    self.set_reg_owned(base, dst, v);
                    return Ok(());
                }
                let v = match self.read_argv_record_mode(irs.as_deref(), double_diamond) {
                    Some(l) => self.heap.alloc_str(l),
                    None => Value::UNDEF,
                };
                self.set_reg_owned(base, dst, v);
            }
        } else {
            let fh = self.reg_at(base + fh_reg as usize);
            if !self.tied_handles.is_empty() {
                let tie_id = self.resolve_io_id(fh).or_else(|| fh.as_ref_target(&self.heap));
                if let Some(&tie_obj) = tie_id.and_then(|id| self.tied_handles.get(&id)) {
                    if ctx == Context::List {
                        self.list_written = false;
                        let v = match self.call_tied_container_method(tie_obj, SymId::READLINE_METHOD, &[], Context::List) {
                            Some(res) => res?,
                            None => Value::UNDEF,
                        };
                        if !self.list_written {
                            for old in self.list_buf.drain(..) {
                                self.heap.release(old);
                            }
                            if v.is_defined(&self.heap) {
                                self.heap.retain(v);
                                self.list_buf.push(v);
                            }
                        }
                        self.heap.release(v);
                        let n = self.list_buf.len() as i64;
                        self.list_written = true;
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(n));
                    } else {
                        let v = match self.call_tied_container_method(tie_obj, SymId::READLINE_METHOD, &[], Context::Scalar) {
                            Some(res) => res?,
                            None => Value::UNDEF,
                        };
                        let v = if v.as_heap().is_some_and(|id| matches!(self.heap.get(id), Some(HeapObj::LvalueElem { .. }))) {
                            let dv = self.deref_lvalue_elem(v);
                            self.heap.retain(dv);
                            self.heap.release(v);
                            dv
                        } else {
                            v
                        };
                        self.set_reg_owned(base, dst, v);
                    }
                    return Ok(());
                }
            }
            if let Some(io_id) = self.resolve_io_id(fh) {
                if ctx == Context::List {
                    let mut lines = Vec::new();
                    loop {
                        let next_res = if let Some(HeapObj::Io(io)) = self.heap.get_mut(io_id) {
                            if let Some(nb) = fixed_bytes {
                                io.read_n_bytes(nb)
                            } else {
                                io.read_record(irs.as_deref())
                            }
                        } else {
                            Ok(None)
                        };
                        match next_res {
                            Ok(Some(l)) => lines.push(self.heap.alloc_str(l)),
                            Ok(None) => break,
                            Err(e) => {
                                let eno = e.raw_os_error().unwrap_or(21);
                                let did = self.heap.alloc(HeapObj::DualVar {
                                    num: eno as f64,
                                    iv: Some(eno as i64),
                                    str_val: e.to_string(),
                                });
                                let ev = Value::from_heap(did);
                                self.set_global_scalar(SymId::MAIN, SymId::OS_ERR, ev);
                                self.heap.release(ev);
                                break;
                            }
                        }
                    }
                    let n = lines.len() as i64;
                    self.list_buf = lines;
                    self.set_reg_owned(base, dst, Value::from_i48_unchecked(n));
                } else {
                    self.last_read_io = Some(io_id);
                    let (next_res, lineno) = if let Some(HeapObj::Io(io)) = self.heap.get_mut(io_id) {
                        let l = if let Some(nb) = fixed_bytes {
                            io.read_n_bytes(nb)
                        } else {
                            io.read_record(irs.as_deref())
                        };
                        (l, io.lineno)
                    } else {
                        (Ok(None), 0)
                    };
                    let next = match next_res {
                        Ok(v) => v,
                        Err(e) => {
                            let eno = e.raw_os_error().unwrap_or(21);
                            let did = self.heap.alloc(HeapObj::DualVar {
                                num: eno as f64,
                                iv: Some(eno as i64),
                                str_val: e.to_string(),
                            });
                            let ev = Value::from_heap(did);
                            self.set_global_scalar(SymId::MAIN, SymId::OS_ERR, ev);
                            self.heap.release(ev);
                            None
                        }
                    };
                    let lno = Value::from_i64(lineno as i64, &mut self.heap);
                    self.set_global_scalar(SymId::MAIN, SymId::INPUT_LINE_NO, lno);
                    let v = next.map(|l| self.heap.alloc_str(l)).unwrap_or(Value::UNDEF);
                    self.set_reg_owned(base, dst, v);
                }
            } else {
                let wmask = self.caller_warnings_mask(0);
                let warn_flag = self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
                if warn_flag || (wmask & warn_flags::IO) != 0 {
                    let fh_name_opt = if let Some((buf, len)) = fh.as_small_str() {
                        Some(String::from_utf8_lossy(&buf[..len]).into_owned())
                    } else {
                        fh.as_heap().and_then(|id| match self.heap.get(id) {
                            Some(HeapObj::Glob(g)) => Some(self.interner.resolve(g.name).to_owned()),
                            Some(HeapObj::Str(s)) => Some(s.clone()),
                            _ => None,
                        })
                    };
                    if let Some(fname) = fh_name_opt {
                        self.emit_runtime_warning(format!(
                            "readline() on unopened filehandle {} at {} line {}.\n",
                            fname,
                            self.current_file(),
                            self.current_line()
                        ))?;
                    }
                }
                self.set_reg_owned(base, dst, Value::UNDEF);
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_subst_dyn_op(
        &mut self,
        fidx: usize,
        fid: usize,
        ip: usize,
        base: usize,
        dst: Reg,
        target_out: Reg,
        target: Reg,
        pat_reg: Reg,
        flags_str: u16,
        repl_reg: Reg,
        negated: bool,
        non_destructive: bool,
    ) -> VmResult<()> {
        let rx = self.resolve_dyn_regex(fid, ip, base, pat_reg, flags_str as u32)?;
        let tv_in = self.reg_at(base + target as usize);
        let text = tv_in.to_perl_string(&self.heap, &self.interner).into_owned();
        let repl = self.reg_at(base + repl_reg as usize).to_perl_string(&self.heap, &self.interner).into_owned();
        let (new_text, count) = self.exec_subst(&rx, &text, &repl);
        if !non_destructive && count > 0 && !self.pos_map.is_empty() {
            let cur_ip = ip.saturating_sub(1);
            let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv_in);
            self.pos_map.remove(&pkey);
        }
        let tv = self.heap.alloc_str(new_text);
        self.set_reg_owned(base, target_out, tv);
        if non_destructive {
            self.set_reg(base, dst, tv);
        } else {
            let hit = if negated { count == 0 } else { count > 0 };
            let rv = if !hit {
                self.heap.alloc_str_val("")
            } else if negated {
                Value::ONE
            } else {
                Value::from_i48_unchecked(count as i64)
            };
            self.set_reg_owned(base, dst, rv);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_subst_eval_op(
        &mut self,
        fidx: usize,
        fid: usize,
        ip: usize,
        base: usize,
        dst: Reg,
        target_out: Reg,
        target: Reg,
        rx_idx: u16,
        eval_sub_idx: u16,
        negated: bool,
        non_destructive: bool,
    ) -> VmResult<()> {
        let rx = self.get_or_compile_sub_regex(fid, rx_idx)?;
        if !self.local_marks.is_empty() {
            self.save_match_state_for_scope();
        }
        let tv_in = self.reg_at(base + target as usize);
        let text = tv_in.to_perl_string(&self.heap, &self.interner).into_owned();
        let eval_fid = self.subs[fid].sub_protos[eval_sub_idx as usize];
        let descs = self.sub_at(eval_fid as usize).upvalues.clone();
        let mut upvals = Vec::with_capacity(descs.len());
        for d in descs {
            let uid = if d.is_local {
                let v = self.reg_at(base + d.index as usize);
                if d.is_cell {
                    if let Some(id) = v.as_heap() {
                        self.heap.retain_id(id);
                        id
                    } else {
                        self.heap.alloc_cell(v)
                    }
                } else {
                    self.heap.alloc_cell(v)
                }
            } else {
                let id = self.frames[fidx].upvalues[d.index as usize];
                self.heap.retain_id(id);
                id
            };
            upvals.push(uid);
        }
        let pos_ctx = if rx.flags.global {
            let cur_ip = ip.saturating_sub(1);
            let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv_in);
            let eff_tv = self.deref_lvalue_elem(tv_in);
            Some((pkey, self.val_pos_sig(eff_tv)))
        } else {
            None
        };
        let (new_text, count) = self.exec_subst_eval(&rx, &text, eval_fid, &upvals, pos_ctx)?;
        for u in upvals {
            self.heap.release_id(u);
        }
        if !non_destructive && count > 0 && !self.pos_map.is_empty() {
            let cur_ip = ip.saturating_sub(1);
            let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv_in);
            self.pos_map.remove(&pkey);
        }
        let tv = self.heap.alloc_str(new_text);
        self.set_reg_owned(base, target_out, tv);
        if non_destructive {
            self.set_reg(base, dst, tv);
        } else {
            let hit = if negated { count == 0 } else { count > 0 };
            let rv = if !hit {
                self.heap.alloc_str_val("")
            } else if negated {
                Value::ONE
            } else {
                Value::from_i48_unchecked(count as i64)
            };
            self.set_reg_owned(base, dst, rv);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_subst_dyn_eval_op(
        &mut self,
        fidx: usize,
        fid: usize,
        ip: usize,
        base: usize,
        dst: Reg,
        target_out: Reg,
        target: Reg,
        pat_reg: Reg,
        flags_str: u16,
        eval_sub_idx: u16,
        negated: bool,
        non_destructive: bool,
    ) -> VmResult<()> {
        let rx = self.resolve_dyn_regex(fid, ip, base, pat_reg, flags_str as u32)?;
        let tv_in = self.reg_at(base + target as usize);
        let text = tv_in.to_perl_string(&self.heap, &self.interner).into_owned();
        let eval_fid = self.subs[fid].sub_protos[eval_sub_idx as usize];
        let descs = self.sub_at(eval_fid as usize).upvalues.clone();
        let mut upvals = Vec::with_capacity(descs.len());
        for d in descs {
            let uid = if d.is_local {
                let v = self.reg_at(base + d.index as usize);
                if d.is_cell {
                    if let Some(id) = v.as_heap() {
                        self.heap.retain_id(id);
                        id
                    } else {
                        self.heap.alloc_cell(v)
                    }
                } else {
                    self.heap.alloc_cell(v)
                }
            } else {
                let id = self.frames[fidx].upvalues[d.index as usize];
                self.heap.retain_id(id);
                id
            };
            upvals.push(uid);
        }
        let pos_ctx = if rx.flags.global {
            let cur_ip = ip.saturating_sub(1);
            let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv_in);
            let eff_tv = self.deref_lvalue_elem(tv_in);
            Some((pkey, self.val_pos_sig(eff_tv)))
        } else {
            None
        };
        let (new_text, count) = self.exec_subst_eval(&rx, &text, eval_fid, &upvals, pos_ctx)?;
        for u in upvals {
            self.heap.release_id(u);
        }
        if !non_destructive && count > 0 && !self.pos_map.is_empty() {
            let cur_ip = ip.saturating_sub(1);
            let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv_in);
            self.pos_map.remove(&pkey);
        }
        let tv = self.heap.alloc_str(new_text);
        self.set_reg_owned(base, target_out, tv);
        if non_destructive {
            self.set_reg(base, dst, tv);
        } else {
            let hit = if negated { count == 0 } else { count > 0 };
            let rv = if !hit {
                self.heap.alloc_str_val("")
            } else if negated {
                Value::ONE
            } else {
                Value::from_i48_unchecked(count as i64)
            };
            self.set_reg_owned(base, dst, rv);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_push_list_flatten_op(&mut self, base: usize, src: Reg, sigil: GlobalSigil) -> VmResult<()> {
        let v = self.reg_at(base + src as usize);
        let ov_opt = if matches!(sigil, GlobalSigil::Array | GlobalSigil::Hash) {
            self.resolve_overload_container(v, sigil == GlobalSigil::Hash)?
        } else {
            None
        };
        let tgt = ov_opt.unwrap_or(v);
        let resolved_tid = if let Some(tid) = tgt.as_ref_target(&self.heap) {
            Some(tid)
        } else if let Some(id) = tgt.as_heap() {
            match self.heap.get(id) {
                Some(HeapObj::Array(_) | HeapObj::Hash(_) | HeapObj::Glob(_)) => Some(id),
                _ => None,
            }
        } else {
            None
        };
        let effective_tid = if let Some(tid) = resolved_tid {
            Some(tid)
        } else if matches!(sigil, GlobalSigil::Array | GlobalSigil::Hash) {
            let strict_refs = self
                .frames
                .last()
                .is_some_and(|f| (f.warnings_mask & warn_flags::STRICT_REFS) != 0);
            if tgt.is_undef() {
                if strict_refs {
                    if let Some(ov) = ov_opt {
                        self.heap.release(ov);
                    }
                    let kind = if sigil == GlobalSigil::Array { "an ARRAY" } else { "a HASH" };
                return Err(self.err_at_cur_parts("Can't use an undefined value as ", kind, " reference"));
                }
                None
            } else {
                let ns = tgt.to_perl_string(&self.heap, &self.interner).into_owned();
                if strict_refs {
                    if let Some(ov) = ov_opt {
                        self.heap.release(ov);
                    }
                    let kind = if sigil == GlobalSigil::Array { "an ARRAY" } else { "a HASH" };
                    return Err(format!(
                        "Can't use string (\"{}\") as {} ref while \"strict refs\" in use at {} line {}.\n",
                        ns,
                        kind,
                        self.current_file(),
                        self.current_line()
                    ));
                }
                let normalized = if ns.contains('\'') { ns.replace('\'', "::") } else { ns };
                let cur_pkg = self.current_package();
                let (gpkg, gsym) = if let Some(pos) = normalized.rfind("::") {
                    let p = &normalized[..pos];
                    let s = &normalized[pos + 2..];
                    (
                        if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) },
                        self.interner.intern(s),
                    )
                } else {
                    (cur_pkg, self.interner.intern(&normalized))
                };
                Some(if sigil == GlobalSigil::Array {
                    self.get_global_array(gpkg, gsym)
                } else {
                    self.get_global_hash(gpkg, gsym)
                })
            }
        } else {
            None
        };
        if let Some(tid) = effective_tid {
            match sigil {
                GlobalSigil::Array => {
                    if let Some(tie_obj) = self.tied_arrays.get_live(tid, &self.heap) {
                        let len = match self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                            Some(res) => {
                                let rv = res?;
                                let n = rv.to_i64(&self.heap).max(0) as usize;
                                self.heap.release(rv);
                                n
                            }
                            None => 0,
                        };
                        for i in 0..len {
                            let iv = Value::from_i64(i as i64, &mut self.heap);
                            let elem = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[iv], Context::Scalar) {
                                Some(res) => res?,
                                None => Value::UNDEF,
                            };
                            self.heap.release(iv);
                            self.list_buf.push(elem);
                        }
                    } else {
                        let items = match self.heap.get(tid) {
                            Some(HeapObj::Array(a)) => a.clone(),
                            Some(HeapObj::Glob(g)) => g
                                .array
                                .and_then(|aid| match self.heap.get(aid) {
                                    Some(HeapObj::Array(a)) => Some(a.clone()),
                                    _ => None,
                                })
                                .unwrap_or_default(),
                            _ => Vec::new(),
                        };
                        for x in items {
                            self.heap.retain(x);
                            self.list_buf.push(x);
                        }
                    }
                }
                GlobalSigil::Hash => {
                    if let Some(tie_obj) = self.tied_hashes.get_live(tid, &self.heap) {
                        let mut cur_k = match self.call_tied_container_method(tie_obj, SymId::FIRSTKEY, &[], Context::Scalar) {
                            Some(res) => res?,
                            None => Value::UNDEF,
                        };
                        while cur_k.is_defined(&self.heap) {
                            let val = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[cur_k], Context::Scalar) {
                                Some(res) => res?,
                                None => Value::UNDEF,
                            };
                            let next_k = match self.call_tied_container_method(tie_obj, SymId::NEXTKEY, &[cur_k], Context::Scalar) {
                                Some(res) => res?,
                                None => Value::UNDEF,
                            };
                            self.list_buf.push(cur_k);
                            self.list_buf.push(val);
                            cur_k = next_k;
                        }
                        self.heap.release(cur_k);
                    } else {
                        if let Some(pkg) = self.stash_hash_pkg(tid) {
                            self.sync_stash_hash(pkg, tid);
                        }
                        let pairs: Vec<(String, Value)> = match self.heap.get(tid) {
                            Some(HeapObj::Hash(m)) => m.entries_vec(),
                            Some(HeapObj::Glob(g)) => {
                                if let Some(hid) = g.hash {
                                    match self.heap.get(hid) {
                                        Some(HeapObj::Hash(m)) => m.entries_vec(),
                                        _ => Vec::new(),
                                    }
                                } else {
                                    Vec::new()
                                }
                            }
                            _ => {
                                if let Some(ov) = ov_opt {
                                    self.heap.release(ov);
                                }
                                return Err(self.err_at("Not a HASH reference"));
                            }
                        };
                        for (k, val) in pairs {
                            let kv = self.heap.alloc_str(k);
                            self.list_buf.push(kv);
                            self.heap.retain(val);
                            self.list_buf.push(val);
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(ov) = ov_opt {
            self.heap.release(ov);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn detach_elem_ref_to_cell(
        &mut self,
        lv_id: GcId,
        lv_gen: u32,
        expected_cid: GcId,
        expected_is_hash: bool,
        expected_key_str: Option<&str>,
        expected_idx: Option<i64>,
        val: Value,
    ) {
        if self.heap.gen_of(lv_id) != lv_gen {
            return;
        }
        let matches_target = match self.heap.get(lv_id) {
            Some(HeapObj::LvalueElem { container, key, is_hash })
                if *container == expected_cid && *is_hash == expected_is_hash =>
            {
                if expected_is_hash {
                    expected_key_str
                        .is_some_and(|eks| key.to_perl_string(&self.heap, &self.interner).as_ref() == eks)
                } else {
                    expected_idx.is_some_and(|eidx| {
                        let mut kidx = key.to_i64(&self.heap);
                        if kidx < 0 {
                            if let Some(HeapObj::Array(arr)) = self.heap.get(expected_cid) {
                                kidx += arr.len() as i64 + 1;
                            }
                        }
                        kidx == eidx
                    })
                }
            }
            _ => false,
        };
        if !matches_target {
            return;
        }
        if let Some(slot) = self.heap.get_mut(lv_id) {
            let old = std::mem::replace(slot, HeapObj::ScalarCell(Value::UNDEF));
            if let HeapObj::LvalueElem { container, key, .. } = old {
                self.heap.release_id(container);
                self.heap.release(key);
            }
            self.heap.cell_set(lv_id, val);
        }
    }

    #[cold]
    #[inline(never)]
    fn get_or_create_elem_ref_id(&mut self, cid: GcId, kv: Value, is_hash: bool) -> GcId {
        let gen = self.heap.gen_of(cid);
        let (khash, key_str_owned, norm_idx) = if is_hash {
            let ks = kv.to_perl_string(&self.heap, &self.interner).into_owned();
            let h = Self::pos_hash_key(&ks);
            (h, Some(ks), 0i64)
        } else {
            let mut idx = kv.to_i64(&self.heap);
            if idx < 0 {
                if let Some(HeapObj::Array(arr)) = self.heap.get(cid) {
                    idx += arr.len() as i64;
                }
            }
            (idx as u64, None, idx)
        };
        if let Some(&(existing, existing_gen)) = self.elem_ref_cells.get(&(cid, gen, khash)) {
            let valid = self.heap.gen_of(existing) == existing_gen
                && match self.heap.get(existing) {
                    Some(HeapObj::LvalueElem { container, key, is_hash: eh })
                        if *container == cid && *eh == is_hash =>
                    {
                        if is_hash {
                            key_str_owned.as_deref().is_some_and(|ks| {
                                key.to_perl_string(&self.heap, &self.interner).as_ref() == ks
                            })
                        } else {
                            let mut kidx = key.to_i64(&self.heap);
                            if kidx < 0 {
                                if let Some(HeapObj::Array(arr)) = self.heap.get(cid) {
                                    kidx += arr.len() as i64;
                                }
                            }
                            kidx == norm_idx
                        }
                    }
                    _ => false,
                };
            if valid {
                self.heap.retain_id(existing);
                return existing;
            }
            self.elem_ref_cells.remove(&(cid, gen, khash));
        }
        if self.elem_ref_cells.len() > 256 {
            let heap = &self.heap;
            self.elem_ref_cells.retain(|&(c, cg, _), &mut (id, g)| {
                heap.gen_of(c) == cg
                    && heap.gen_of(id) == g
                    && matches!(heap.get(id), Some(HeapObj::LvalueElem { .. }))
            });
        }
        self.heap.retain_id(cid);
        self.heap.retain(kv);
        let lv = self.heap.alloc(HeapObj::LvalueElem { container: cid, key: kv, is_hash });
        let lv_gen = self.heap.gen_of(lv);
        self.elem_ref_cells.insert((cid, gen, khash), (lv, lv_gen));
        lv
    }

    #[cold]
    #[inline(never)]
    fn exec_push_elem_refs_op(&mut self, base: usize, src: Reg, is_hash: bool) {
        let tv = self.reg_at(base + src as usize);
        let Some(cid) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) else {
            return;
        };
        if is_hash {
            let keys: Vec<String> = match self.heap.get(cid) {
                Some(HeapObj::Hash(m)) => m.keys_vec(),
                _ => Vec::new(),
            };
            for k in keys {
                let kv = self.heap.alloc_str(k);
                let lv = self.get_or_create_elem_ref_id(cid, kv, true);
                self.heap.release(kv);
                let rv = self.heap.alloc_ref(lv);
                self.heap.release_id(lv);
                self.list_buf.push(rv);
            }
        } else {
            let len = match self.heap.get(cid) {
                Some(HeapObj::Array(a)) => a.len(),
                _ => 0,
            };
            for i in 0..len {
                let kv = Value::from_i48_unchecked(i as i64);
                let lv = self.get_or_create_elem_ref_id(cid, kv, false);
                let rv = self.heap.alloc_ref(lv);
                self.heap.release_id(lv);
                self.list_buf.push(rv);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn exec_make_elem_ref_op(&mut self, base: usize, dst: Reg, target: Reg, key: Reg, is_hash: bool) -> VmResult<()> {
        let tv = self.reg_at(base + target as usize);
        let kv = self.reg_at(base + key as usize);
        let Some(cid) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) else {
            let cell = self.heap.alloc_cell(Value::UNDEF);
            let rv = self.heap.alloc_ref(cell);
            self.heap.release_id(cell);
            self.set_reg_owned(base, dst, rv);
            return Ok(());
        };
        if !is_hash {
            let mut idx = kv.to_i64(&self.heap);
            let elem_opt = match self.heap.get(cid) {
                Some(HeapObj::Array(arr)) => {
                    if idx < 0 { idx += arr.len() as i64; }
                    if idx >= 0 { arr.get(idx as usize).copied() } else { None }
                }
                _ => None,
            };
            if let Some(elem) = elem_opt {
                if let Some(eid) = elem.as_heap() {
                    if matches!(self.heap.get(eid), Some(HeapObj::LvalueSubstr { .. } | HeapObj::LvalueElem { .. })) {
                        let rv = self.heap.alloc_ref(eid);
                        self.set_reg_owned(base, dst, rv);
                        return Ok(());
                    }
                }
            }
        }
        let lv = self.get_or_create_elem_ref_id(cid, kv, is_hash);
        let rv = self.heap.alloc_ref(lv);
        self.heap.release_id(lv);
        self.set_reg_owned(base, dst, rv);
        Ok(())
    }

    fn exec_index_set_op(&mut self, base: usize, target: Reg, key: Reg, val: Reg, is_hash: bool) -> VmResult<()> {
        let mut tv = self.reg_at(base + target as usize);
        let vv = self.reg_at(base + val as usize);
        if key == u16::MAX && !is_hash {
            if let Some(id) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
                if matches!(self.heap.get(id), Some(HeapObj::Hash(_))) {
                    let n = vv.to_i64(&self.heap).max(0) as usize;
                    if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                        m.reserve_min_buckets(n);
                    }
                    return Ok(());
                }
                if matches!(self.heap.get(id), Some(HeapObj::Array(_))) {
                    let new_len = (vv.to_i64(&self.heap) + 1).max(0) as usize;
                    if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                        let lv = Value::from_i64(new_len as i64, &mut self.heap);
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORESIZE, &[lv], Context::Void) {
                            let r = res?;
                            self.heap.release(r);
                        }
                        self.heap.release(lv);
                    } else {
                        let mut removed = Vec::new();
                        let mut extended_range: Option<(usize, usize)> = None;
                        if let Some(HeapObj::Array(arr)) = self.heap.get_mut(id) {
                            if new_len > arr.len() {
                                let old_len = arr.len();
                                arr.resize(new_len, Value::UNDEF);
                                extended_range = Some((old_len, new_len));
                            } else if new_len < arr.len() {
                                removed = arr.split_off(new_len);
                            }
                        }
                        if let Some((old_len, nl)) = extended_range {
                            let slots = self.deleted_array_slots.entry(id).or_default();
                            for s in old_len..nl {
                                slots.insert(s);
                            }
                        }
                        for rv in removed {
                            if rv.is_heap() {
                                self.heap.release(rv);
                            }
                        }
                        if !self.deleted_array_slots.is_empty() {
                            if let Some(slots) = self.deleted_array_slots.get_mut(&id) {
                                slots.retain(|&s| s < new_len);
                                if slots.is_empty() {
                                    self.deleted_array_slots.remove(&id);
                                }
                            }
                        }
                    }
                    return Ok(());
                }
            }
            return Ok(());
        }
        let kv = self.reg_at(base + key as usize);
        if !is_hash && kv == Value::from_small_str("\x00KEYS").unwrap() {
            if let Some(id) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
                let n = vv.to_i64(&self.heap).max(0) as usize;
                if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                    m.reserve_min_buckets(n);
                }
            }
            return Ok(());
        }
        if kv.is_undef() && !is_hash {
            if tv.is_small_str() || matches!(tv.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_))) {
                let ns = tv.to_perl_string(&self.heap, &self.interner).into_owned();
                if self.frames.last().is_some_and(|f| (f.warnings_mask & warn_flags::STRICT_REFS) != 0) {
                    return Err(self.err_strict_ref(&ns, "SCALAR"));
                }
                let cid = self.resolve_symbolic_scalar_cell(&ns);
                self.heap.cell_set(cid, vv);
                return Ok(());
            }
            if let Some(id) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
                if matches!(self.heap.get(id), Some(HeapObj::LvalueSubstr { .. } | HeapObj::LvalueElem { .. })) {
                    self.write_lvalue_target(Value::from_heap(id), vv)?;
                    return Ok(());
                }
                if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                    self.invalidate_pos_cell(id);
                    self.write_cell_maybe_tied(id, vv)?;
                    return Ok(());
                }
                if matches!(self.heap.get(id), Some(HeapObj::Glob(_))) {
                    self.assign_glob_to_id(id, vv);
                    return Ok(());
                }
                if matches!(self.heap.get(id), Some(HeapObj::Regex(_))) {
                    self.heap.retain(vv);
                    if self.heap.blessed(id).is_none() {
                        let re_sym = self.interner.intern("Regexp");
                        self.heap.set_blessed(id, Some(re_sym));
                    }
                    if let Some(slot) = self.heap.get_mut(id) {
                        *slot = HeapObj::ScalarCell(vv);
                    }
                    return Ok(());
                }
                if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                    self.heap.cell_set(id, vv);
                    return Ok(());
                }
                if matches!(self.heap.get(id), Some(HeapObj::Closure { .. })) && vv.is_undef() {
                    let old_upvals = if let Some(HeapObj::Closure { func_id, upvalues, .. }) = self.heap.get_mut(id) {
                        *func_id = u32::MAX;
                        std::mem::take(upvalues)
                    } else {
                        Vec::new()
                    };
                    for uid in old_upvals {
                        self.heap.release_id(uid);
                    }
                    return Ok(());
                }
                if !matches!(self.heap.get(id), Some(HeapObj::Array(_))) {
                    return Ok(());
                }
            }
        }
        if tv.is_undef() {
            let rv = if is_hash {
                self.heap.alloc_hash_ref(PerlHash::new())
            } else {
                let v = self.heap.take_scratch_vec();
                self.heap.alloc_array_ref(v)
            };
            self.set_reg_owned(base, target, rv);
            tv = rv;
        }
        let ov_opt = if kv.is_undef() && !is_hash {
            None
        } else {
            self.resolve_overload_container(tv, is_hash)?
        };
        let tgt = ov_opt.unwrap_or(tv);
        let raw_tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let tid = if !kv.is_undef() {
            if is_hash {
                self.resolve_sym_hash_target(tgt, raw_tid)?
            } else {
                self.resolve_sym_array_target(tgt, raw_tid)?
            }
        } else {
            raw_tid
        };
        if let Some(id) = tid {
            if self.is_named_capture_hash(id) {
                if let Some(ov) = ov_opt {
                    self.heap.release(ov);
                }
                return Err(self.err_at("Modification of a read-only value attempted"));
            }
            if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                self.heap.cell_set(id, vv);
            } else if is_hash {
                if self.is_named_capture_hash(id) {
                    if let Some(ov) = ov_opt {
                        self.heap.release(ov);
                    }
                    return Err(self.err_at("Modification of a read-only value attempted"));
                }
                if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                    if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[kv, vv], Context::Void) {
                        let r = res?;
                        self.heap.release(r);
                    }
                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                    return Ok(());
                }
                let sbuf: [u8; 6];
                let owned: String;
                let k_ref: &str = if let Some((b, l)) = kv.as_small_str() {
                    sbuf = b;
                    unsafe { std::str::from_utf8_unchecked(&sbuf[..l]) }
                } else {
                    owned = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                    owned.as_str()
                };
                if !self.readonly_hash_keys.is_empty()
                    && self.readonly_hash_keys.contains(&(id, self.heap.gen_of(id), k_ref.to_owned()))
                {
                    if let Some(ov) = ov_opt {
                        self.heap.release(ov);
                    }
                    return Err(self.err_at("Modification of a read-only value attempted"));
                }
                if let Some(stash_pkg) = self.stash_hash_pkg(id) {
                    self.write_stash_hash_entry(stash_pkg, k_ref, vv);
                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                    return Ok(());
                }
                if id == self.sig_hash_id {
                    self.sync_sig_entry(k_ref, vv)?;
                }
                if !self.pos_map.is_empty() {
                    let hk = Self::pos_hash_key(k_ref);
                    self.invalidate_pos_elem(id, hk);
                }
                self.heap.retain(vv);
                let old = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                    m.insert_borrowed(k_ref, vv)
                } else {
                    self.heap.release(vv);
                    None
                };
                if let Some(ov) = old {
                    if let Some(oid) = ov.as_heap() {
                        if let Some(HeapObj::Glob(g)) = self.heap.get(oid) {
                            if g.io.is_some()
                                && g.io == self.last_read_io
                                && !matches!(vv.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Glob(_)))
                            {
                                self.last_read_io = None;
                            }
                        }
                    }
                    self.heap.release(ov);
                }
            } else {
                if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                    if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&id) {
                        self.isa_epoch += 1;
                    }
                    let mut idx = kv.to_i64(&self.heap);
                    let allow_neg = idx < 0 && self.tied_array_allows_negative_indices(tie_obj);
                    if idx < 0 && !allow_neg {
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                            let rv = res?;
                            let sz = rv.to_i64(&self.heap);
                            self.heap.release(rv);
                            if sz < 0 {
                                if let Some(ov) = ov_opt { self.heap.release(ov); }
                                return Err(self.err_at("FETCHSIZE returned a negative value"));
                            }
                            idx += sz;
                        }
                    }
                    if idx >= 0 || allow_neg {
                        let iv = Value::from_i64(idx, &mut self.heap);
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[iv, vv], Context::Void) {
                            let r = res?;
                            self.heap.release(r);
                        }
                        self.heap.release(iv);
                    }
                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                    return Ok(());
                }
                if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&id) {
                    self.isa_epoch += 1;
                }
                let mut idx = kv.to_i64(&self.heap);
                let lv_id_opt = if let Some(HeapObj::Array(arr)) = self.heap.get(id) {
                    if idx < 0 { idx += arr.len() as i64; }
                    if idx >= 0 {
                        arr.get(idx as usize).and_then(|v| v.as_heap()).filter(|&eid| {
                            matches!(self.heap.get(eid), Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }))
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(lv_id) = lv_id_opt {
                    self.write_lvalue_target(Value::from_heap(lv_id), vv)?;
                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                    return Ok(());
                }
                self.heap.retain(vv);
                let mut gap_range: Option<(usize, usize)> = None;
                let old = if let Some(HeapObj::Array(arr)) = self.heap.get_mut(id) {
                    if idx >= 0 {
                        let u = idx as usize;
                        if u >= arr.len() {
                            let old_len = arr.len();
                            arr.resize(u + 1, Value::UNDEF);
                            if u > old_len {
                                gap_range = Some((old_len, u));
                            }
                        }
                        let prev = arr[u];
                        arr[u] = vv;
                        Some(prev)
                    } else {
                        self.heap.release(vv);
                        None
                    }
                } else {
                    self.heap.release(vv);
                    None
                };
                if let Some((old_len, u)) = gap_range {
                    let slots = self.deleted_array_slots.entry(id).or_default();
                    for s in old_len..u {
                        slots.insert(s);
                    }
                }
                if idx >= 0 && !self.pos_map.is_empty() {
                    self.invalidate_pos_elem(id, idx as u64);
                }
                if idx >= 0 && !self.deleted_array_slots.is_empty() {
                    if let Some(slots) = self.deleted_array_slots.get_mut(&id) {
                        slots.remove(&(idx as usize));
                        if slots.is_empty() {
                            self.deleted_array_slots.remove(&id);
                        }
                    }
                }
                if let Some(ov) = old {
                    if let Some(oid) = ov.as_heap() {
                        if let Some(HeapObj::Glob(g)) = self.heap.get(oid) {
                            if g.io.is_some()
                                && g.io == self.last_read_io
                                && !matches!(vv.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Glob(_)))
                            {
                                self.last_read_io = None;
                            }
                        }
                    }
                    self.heap.release(ov);
                }
            }
        } else if kv.is_undef() && !is_hash && !tv.is_undef() {
            let ns = tv.to_perl_string(&self.heap, &self.interner).into_owned();
            if self.frames.last().is_some_and(|f| (f.warnings_mask & warn_flags::STRICT_REFS) != 0) {
                if let Some(ov) = ov_opt { self.heap.release(ov); }
                return Err(self.err_strict_ref(&ns, "SCALAR"));
            }
            let cid = self.resolve_symbolic_scalar_cell(&ns);
            self.heap.cell_set(cid, vv);
        }
        if let Some(ov) = ov_opt { self.heap.release(ov); }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn exec_hash_inc_concat_const_op(
        &mut self,
        base: usize,
        target: Reg,
        str_idx: u16,
        src: Reg,
        delta: i8,
        dst: Reg,
        is_post: bool,
        want_val: bool,
        magic_str: bool,
        is_suffix: bool,
    ) {
        let mut tv = self.reg_at(base + target as usize);
        if tv.is_undef() {
            let rv = self.heap.alloc_hash_ref(PerlHash::new());
            self.set_reg_owned(base, target, rv);
            tv = rv;
        }
        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
        let Some(id) = tid else {
            if want_val {
                self.set_reg_owned(base, dst, Value::from_i48_unchecked(delta as i64));
            }
            return;
        };
        let fid = self.frame_at(self.frames.len() - 1).func_id as usize;
        let vb = self.reg_at(base + src as usize);
        let mut stack_buf = [0u8; 64];
        let stack_len = if let Some(ib) = vb.as_inline_int() {
            let pbytes = self.sub_at(fid).const_strs[str_idx as usize].as_bytes();
            let plen = pbytes.len();
            if plen <= 43 {
                let total = unsafe {
                    let ptr = stack_buf.as_mut_ptr();
                    if is_suffix {
                        let dl = write_i64_at_ptr(ib, ptr);
                        if plen <= 24 {
                            crate::gc::copy_short_bytes_le24(pbytes.as_ptr(), ptr.add(dl), plen);
                        } else {
                            std::ptr::copy_nonoverlapping(pbytes.as_ptr(), ptr.add(dl), plen);
                        }
                        dl + plen
                    } else {
                        if plen <= 24 {
                            crate::gc::copy_short_bytes_le24(pbytes.as_ptr(), ptr, plen);
                        } else {
                            std::ptr::copy_nonoverlapping(pbytes.as_ptr(), ptr, plen);
                        }
                        let dl = write_i64_at_ptr(ib, ptr.add(plen));
                        plen + dl
                    }
                };
                Some(total)
            } else {
                None
            }
        } else {
            None
        };
        let k_owned_opt = if stack_len.is_none() {
            let affix = &self.subs[fid].const_strs[str_idx as usize];
            let sb = vb.to_perl_string(&self.heap, &self.interner);
            let mut out = String::with_capacity(affix.len() + sb.len());
            if is_suffix {
                out.push_str(&sb);
                out.push_str(affix);
            } else {
                out.push_str(affix);
                out.push_str(&sb);
            }
            Some(out)
        } else {
            None
        };
        let k_str = if let Some(sl) = stack_len {
            unsafe { std::str::from_utf8_unchecked(&stack_buf[..sl]) }
        } else {
            k_owned_opt.as_deref().unwrap()
        };
        let fast_old = match self.heap.get_mut(id) {
            Some(HeapObj::Hash(m)) => {
                if k_str.len() <= 15 {
                    m.try_inc_int(Value::UNDEF, Some(k_str), delta as i64)
                } else if !matches!(m, PerlHash::Map(_)) {
                    let old_v = m.get_str(k_str).unwrap_or(Value::UNDEF);
                    if let Some(ii) = old_v.as_inline_int() {
                        let next = ii + delta as i64;
                        if (crate::value::INT48_MIN..=crate::value::INT48_MAX).contains(&next) {
                            let nv = Value::from_i48_unchecked(next);
                            m.insert_borrowed(k_str, nv);
                            old_v
                        } else {
                            Value::UNDEF
                        }
                    } else if old_v.is_undef() {
                        let nv = Value::from_i48_unchecked(delta as i64);
                        m.insert_borrowed(k_str, nv);
                        Value::ZERO
                    } else {
                        Value::UNDEF
                    }
                } else {
                    m.try_inc_long_str(k_str, delta as i64)
                }
            }
            _ => Value::UNDEF,
        };
        if !fast_old.is_undef() {
            if want_val {
                let rv = if is_post {
                    fast_old
                } else {
                    Value::from_i48_unchecked(fast_old.as_inline_int().unwrap() + delta as i64)
                };
                self.set_reg(base, dst, rv);
            }
            return;
        }
        let k_owned = if let Some(sl) = stack_len {
            unsafe { std::str::from_utf8_unchecked(&stack_buf[..sl]) }.to_owned()
        } else {
            k_owned_opt.unwrap()
        };
        let old_v = match self.heap.get(id) {
            Some(HeapObj::Hash(m)) => m.get_str(&k_owned).unwrap_or(Value::UNDEF),
            _ => Value::UNDEF,
        };
        let new_v = if magic_str && delta > 0 {
            let is_str = old_v.is_small_str()
                || matches!(old_v.as_heap().and_then(|hid| self.heap.get(hid)), Some(HeapObj::Str(_)));
            if is_str {
                let s = old_v.to_perl_string(&self.heap, &self.interner);
                if let Some(ms) = crate::value::perl_str_inc(&s) {
                    self.heap.alloc_str(ms)
                } else {
                    self.num_to_value(old_v.to_f64(&self.heap) + delta as f64)
                }
            } else {
                self.num_to_value(old_v.to_f64(&self.heap) + delta as f64)
            }
        } else {
            self.num_to_value(old_v.to_f64(&self.heap) + delta as f64)
        };
        self.heap.retain(new_v);
        let prev = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
            m.insert(k_owned, new_v)
        } else {
            self.heap.release(new_v);
            None
        };
        if want_val {
            self.set_reg(base, dst, if is_post { old_v } else { new_v });
        }
        self.heap.release(new_v);
        if let Some(ov) = prev {
            self.heap.release(ov);
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn exec_subst_regex_op(
        &mut self,
        fidx: usize,
        fid: usize,
        ip: usize,
        base: usize,
        dst: Reg,
        target_out: Reg,
        target: Reg,
        rx_idx: u16,
        repl_reg: Reg,
        negated: bool,
        non_destructive: bool,
    ) -> VmResult<()> {
        let rx = self.get_or_compile_sub_regex(fid, rx_idx)?;
        if !self.local_marks.is_empty() {
            self.save_match_state_for_scope();
        }
        let tv_in = self.reg_at(base + target as usize);
        let rv_in = self.reg_at(base + repl_reg as usize);
        let text_owned: String;
        let text_ref: &str = if let Some(id) = tv_in.as_heap() {
            if let Some(HeapObj::Str(s)) = self.heap.get(id) {
                s.as_str()
            } else {
                text_owned = tv_in.to_perl_string(&self.heap, &self.interner).into_owned();
                text_owned.as_str()
            }
        } else {
            text_owned = tv_in.to_perl_string(&self.heap, &self.interner).into_owned();
            text_owned.as_str()
        };
        let repl_owned: String;
        let repl_buf: [u8; 6];
        let repl_ref: &str = if let Some((b, l)) = rv_in.as_small_str() {
            repl_buf = b;
            unsafe { std::str::from_utf8_unchecked(&repl_buf[..l]) }
        } else if let Some(id) = rv_in.as_heap() {
            if let Some(HeapObj::Str(s)) = self.heap.get(id) {
                s.as_str()
            } else {
                repl_owned = rv_in.to_perl_string(&self.heap, &self.interner).into_owned();
                repl_owned.as_str()
            }
        } else {
            repl_owned = rv_in.to_perl_string(&self.heap, &self.interner).into_owned();
            repl_owned.as_str()
        };
        let need_match_vars = self.uses_match_vars;
        let mut last_caps = std::mem::take(&mut self.last_captures);
        let (new_text_opt, count, match_info) =
            exec_subst_pure(&rx, text_ref, repl_ref, need_match_vars, &mut last_caps);
        self.last_captures = last_caps;
        if let Some(info) = match_info {
            self.apply_match_info(info);
        } else if count > 0 && self.uses_match_vars {
            if let Some(lp) = self.last_captures.last_valid_val(&mut self.heap) {
                self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, lp);
                self.heap.release(lp);
            }
        }
        if !non_destructive && count > 0 && !self.pos_map.is_empty() {
            let cur_ip = ip.saturating_sub(1);
            let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv_in);
            self.pos_map.remove(&pkey);
        }
        let tv = if let Some(new_text) = new_text_opt {
            let v = self.heap.alloc_str(new_text);
            self.set_reg_owned(base, target_out, v);
            v
        } else {
            self.set_reg(base, target_out, tv_in);
            tv_in
        };
        if non_destructive {
            self.set_reg(base, dst, tv);
        } else {
            let hit = if negated { count == 0 } else { count > 0 };
            let rv = if !hit {
                self.heap.alloc_str_val("")
            } else if negated {
                Value::ONE
            } else {
                Value::from_i48_unchecked(count as i64)
            };
            self.set_reg_owned(base, dst, rv);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_translit_op(
        &mut self,
        fidx: usize,
        fid: usize,
        ip: usize,
        base: usize,
        dst: Reg,
        target_out: Reg,
        target: Reg,
        search_str: u16,
        replace_str: u16,
        flags_str: u16,
        negated: bool,
        non_destructive: bool,
    ) {
        let tv_in = self.reg_at(base + target as usize);
        let f = RegexFlags::from_str(&self.subs[fid].const_strs[flags_str as usize]);
        let replace_empty = self.sub_at(fid).const_strs[replace_str as usize].is_empty();
        // Fast zero-allocation count-only path (`$s =~ tr/a-z//` or `$s =~ tr/0-9//c`):
        // target string is unchanged, so avoid cloning or allocating a new HeapObj::Str.
        if !non_destructive && replace_empty && !f.translit_del && !f.translit_squash {
            let count = {
                let text = tv_in.to_perl_string(&self.heap, &self.interner);
                let raw_s = &self.subs[fid].const_strs[search_str as usize];
                let s = unescape_tr_octal(raw_s);
                crate::regex_engine::count_tr_only(&text, &s, f)
            };
            if count > 0 && !self.pos_map.is_empty() {
                let cur_ip = ip.saturating_sub(1);
                let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv_in);
                self.pos_map.remove(&pkey);
            }
            if target_out != target {
                self.set_reg(base, target_out, tv_in);
            }
            let rv = if negated {
                if count == 0 { Value::ONE } else { self.heap.alloc_str_val("") }
            } else {
                Value::from_i48_unchecked(count as i64)
            };
            self.set_reg_owned(base, dst, rv);
            return;
        }
        let text = tv_in.to_perl_string(&self.heap, &self.interner).into_owned();
        let raw_s = self.sub_at(fid).const_strs[search_str as usize].clone();
        let raw_r = self.sub_at(fid).const_strs[replace_str as usize].clone();
        let s = unescape_tr_octal(&raw_s);
        let r = unescape_tr_octal(&raw_r);
        let (new_text, count) = apply_tr(&text, &s, &r, f);
        if !non_destructive && count > 0 && !self.pos_map.is_empty() {
            let cur_ip = ip.saturating_sub(1);
            let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv_in);
            self.pos_map.remove(&pkey);
        }
        let tv = self.heap.alloc_str(new_text);
        self.set_reg_owned(base, target_out, tv);
        if non_destructive {
            self.set_reg(base, dst, tv);
        } else {
            let rv = if negated {
                if count == 0 { Value::ONE } else { self.heap.alloc_str_val("") }
            } else {
                Value::from_i48_unchecked(count as i64)
            };
            self.set_reg_owned(base, dst, rv);
        }
    }

    #[inline(never)]
    fn exec_call_builtin_op(
        &mut self,
        bid: BuiltinId,
        dst: Reg,
        fh_reg: Reg,
        ctx: Context,
        eff_ctx: Context,
        base: usize,
    ) -> VmResult<()> {
        if bid == BuiltinId::Split && ctx == Context::List && self.list_buf.len() == 2
            && self.exec_split_space_builtin_op(dst, base)
        {
            return Ok(());
        }
        let fh_val = if fh_reg != u16::MAX {
            Some(self.reg_at(base + fh_reg as usize))
        } else {
            None
        };
        let mut args = std::mem::take(&mut self.list_buf);
        if bid == BuiltinId::Select && args.len() != 4 {
            let out = self.exec_select1(args.first().copied());
            for a in args.drain(..) {
                if a.is_heap() {
                    self.heap.release(a);
                }
            }
            if self.list_buf.is_empty() && args.capacity() > self.list_buf.capacity() {
                self.list_buf = args;
            }
            if eff_ctx == Context::List {
                for old in self.list_buf.drain(..) {
                    self.heap.release(old);
                }
                self.heap.retain(out);
                self.list_buf.push(out);
                self.list_written = true;
            }
            self.set_reg_owned(base, dst, out);
            return Ok(());
        }
        if bid == BuiltinId::Caller {
            let has_expr = !args.is_empty();
            let depth = args.first().map(|v| v.to_i64(&self.heap).max(0) as usize).unwrap_or(0);
            for a in args.drain(..) {
                if a.is_heap() {
                    self.heap.release(a);
                }
            }
            if self.list_buf.is_empty() && args.capacity() > self.list_buf.capacity() {
                self.list_buf = args;
            }
            if has_expr && self.current_package() == self.interner.intern("DB") {
                self.populate_db_args(depth)?;
            }
            if let Some((pkg, file, line, sub_name, has_args, want, eval_text, is_req)) = self.caller_tuple(depth) {
                if ctx == Context::List {
                    self.list_buf.clear();
                    let pv = self.heap.alloc_str(pkg);
                    let fv = self.heap.alloc_str(file);
                    let lv = Value::from_i48_unchecked(line as i64);
                    let sv = self.heap.alloc_str(sub_name);
                    let hv = if has_args { Value::ONE } else { Value::FALSE };
                    let wv = match want {
                        Context::List => Value::ONE,
                        Context::Scalar => Value::FALSE,
                        Context::Void => Value::UNDEF,
                    };
                    let ev = match eval_text {
                        Some(s) => self.heap.alloc_str(s),
                        None => Value::UNDEF,
                    };
                    let rv = match is_req {
                        Some(s) if !s.is_empty() => Value::ONE,
                        Some(_) => Value::FALSE,
                        None => Value::UNDEF,
                    };
                    self.list_buf.extend_from_slice(&[pv, fv, lv, sv, hv, wv, ev, rv]);
                    if has_expr {
                        let (h_bits, h_ref) = self.caller_hints_at(depth);
                        let bv = Value::from_i64(h_bits, &mut self.heap);
                        let bitmask_v = self.heap.alloc_str(String::new());
                        self.list_buf.extend_from_slice(&[bv, bitmask_v, h_ref]);
                        self.list_written = true;
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(11));
                    } else {
                        self.list_written = true;
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(8));
                    }
                } else {
                    let pv = self.heap.alloc_str(pkg);
                    self.set_reg_owned(base, dst, pv);
                }
            } else {
                if ctx == Context::List {
                    self.list_buf.clear();
                    self.list_written = true;
                }
                self.set_reg_owned(base, dst, Value::UNDEF);
            }
            return Ok(());
        }
        if bid == BuiltinId::Die {
            return self.exec_die_builtin(&mut args);
        }
        if bid == BuiltinId::Warn {
            self.exec_warn_builtin(base, dst, &mut args)?;
            return Ok(());
        }
        if !self.tied_arrays.is_empty()
            && matches!(
                bid,
                BuiltinId::Push
                    | BuiltinId::Pop
                    | BuiltinId::Shift
                    | BuiltinId::Unshift
                    | BuiltinId::Splice
            )
        {
            let aid_opt = args
                .first()
                .and_then(|v| v.as_ref_target(&self.heap).or_else(|| v.as_heap()));
            if let Some(tie_obj) = aid_opt.and_then(|id| self.tied_arrays.get_live(id, &self.heap)) {
                let method = match bid {
                    BuiltinId::Push => SymId::PUSH_METHOD,
                    BuiltinId::Pop => SymId::POP_METHOD,
                    BuiltinId::Shift => SymId::SHIFT_METHOD,
                    BuiltinId::Unshift => SymId::UNSHIFT_METHOD,
                    BuiltinId::Splice => SymId::SPLICE_METHOD,
                    _ => unreachable!(),
                };
                let call_ctx = if bid == BuiltinId::Splice { ctx } else { Context::Scalar };
                if let Some(res) = self.call_tied_container_method(tie_obj, method, &args[1..], call_ctx) {
                    for a in args.drain(..) {
                        if a.is_heap() {
                            self.heap.release(a);
                        }
                    }
                    if self.list_buf.is_empty() && args.capacity() > self.list_buf.capacity() {
                        self.list_buf = args;
                    }
                    let val = res?;
                    if ctx == Context::List {
                        if bid != BuiltinId::Splice {
                            for old in self.list_buf.drain(..) {
                                self.heap.release(old);
                            }
                            self.heap.retain(val);
                            self.list_buf.push(val);
                        }
                        self.list_written = true;
                    }
                    self.set_reg_owned(base, dst, val);
                    return Ok(());
                } else if bid == BuiltinId::Splice {
                    let pkg = tie_obj
                        .as_blessable_or_target(&self.heap)
                        .and_then(|tid| self.heap.blessed(tid))
                        .unwrap_or(SymId::MAIN);
                    for a in args.drain(..) {
                        if a.is_heap() {
                            self.heap.release(a);
                        }
                    }
                    if self.list_buf.is_empty() && args.capacity() > self.list_buf.capacity() {
                        self.list_buf = args;
                    }
                    return Err(format!(
                        "Can't locate object method \"SPLICE\" via package \"{}\"",
                        self.interner.resolve(pkg)
                    ));
                }
            }
        }
        if matches!(bid, BuiltinId::Tie | BuiltinId::Tied | BuiltinId::Untie) {
            if let Some(&arg0) = args.first() {
                if let Some(lv_id) = arg0.as_heap() {
                    if let Some(HeapObj::LvalueElem { container, key, is_hash }) = self.heap.get(lv_id) {
                        let (container, key, is_hash) = (*container, *key, *is_hash);
                        if !is_hash && key.is_undef() {
                            self.heap.retain_id(container);
                            self.heap.release(arg0);
                            args[0] = Value::from_heap(container);
                        } else if !is_hash && matches!(self.heap.get(container), Some(HeapObj::Array(_))) {
                            let mut idx = key.to_i64(&self.heap);
                            let cell_opt = match self.heap.get(container) {
                                Some(HeapObj::Array(a)) => {
                                    if idx < 0 { idx += a.len() as i64; }
                                    if idx >= 0 {
                                        a.get(idx as usize).copied()
                                    } else {
                                        None
                                    }
                                }
                                _ => None,
                            };
                            if let Some(existing) = cell_opt {
                                if let Some(cid) = existing.as_heap().filter(|&id| matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_)))) {
                                    self.heap.retain_id(cid);
                                    self.heap.release(arg0);
                                    args[0] = Value::from_heap(cid);
                                } else if bid == BuiltinId::Tie && idx >= 0 {
                                    let cell = self.heap.alloc_cell(existing);
                                    if let Some(HeapObj::Array(a)) = self.heap.get_mut(container) {
                                        let u = idx as usize;
                                        if u < a.len() {
                                            let old = a[u];
                                            a[u] = Value::from_heap(cell);
                                            self.heap.retain_id(cell);
                                            if old.is_heap() {
                                                self.heap.release(old);
                                            }
                                        }
                                    }
                                    self.heap.release(arg0);
                                    args[0] = Value::from_heap(cell);
                                }
                            } else if bid == BuiltinId::Tie && idx >= 0 {
                                let cell = self.heap.alloc_cell(Value::UNDEF);
                                if let Some(HeapObj::Array(a)) = self.heap.get_mut(container) {
                                    let u = idx as usize;
                                    if u >= a.len() {
                                        a.resize(u + 1, Value::UNDEF);
                                    }
                                    a[u] = Value::from_heap(cell);
                                    self.heap.retain_id(cell);
                                }
                                self.heap.release(arg0);
                                args[0] = Value::from_heap(cell);
                            }
                        }
                    }
                }
            }
        }
        if !self.tied_scalars.is_empty() {
            let check_idx = match bid {
                BuiltinId::Chdir | BuiltinId::Truncate | BuiltinId::Stat | BuiltinId::Lstat => Some(0),
                BuiltinId::Chmod => Some(1),
                BuiltinId::Chown | BuiltinId::Utime | BuiltinId::Open => Some(2),
                _ => None,
            };
            if let Some(ai) = check_idx {
                if let Some(&arg_v) = args.get(ai) {
                    if let Some(cid) = arg_v.as_ref_target(&self.heap) {
                        if self.tied_scalars.contains_live(cid, &self.heap) {
                            let fetched = self.read_cell_maybe_tied(cid)?;
                            if fetched.as_heap().is_some_and(|fid_h| matches!(self.heap.get(fid_h), Some(HeapObj::Glob(_)))) {
                                self.heap.release(args[ai]);
                                args[ai] = fetched;
                            } else {
                                self.heap.release(fetched);
                            }
                        }
                    }
                }
            }
        }
        if !self.pos_map.is_empty() && matches!(bid, BuiltinId::Chomp | BuiltinId::Chop) {
            if args.is_empty() {
                self.invalidate_pos_cell(self.underscore_cell);
            } else if let Some(cid) = args[0].as_heap() {
                self.invalidate_pos_cell(cid);
            }
        }
        if !self.overloads.is_empty() {
            if matches!(
                bid,
                BuiltinId::Int
                    | BuiltinId::Abs
                    | BuiltinId::Sqrt
                    | BuiltinId::Sin
                    | BuiltinId::Cos
                    | BuiltinId::Exp
                    | BuiltinId::Log
            ) {
                for a in &mut args {
                    if self.is_overloaded(*a) {
                        let f = self.overload_to_f64(*a)?;
                        let nv = self.num_to_value(f);
                        self.heap.release(*a);
                        *a = nv;
                    }
                }
            } else if bid == BuiltinId::Sprintf {
                self.coerce_sprintf_overload_args(&mut args)?;
            } else if matches!(
                bid,
                BuiltinId::Print
                    | BuiltinId::Say
                    | BuiltinId::Printf
                    | BuiltinId::Lc
                    | BuiltinId::Uc
                    | BuiltinId::Lcfirst
                    | BuiltinId::Ucfirst
                    | BuiltinId::Fc
                    | BuiltinId::Quotemeta
                    | BuiltinId::Ord
                    | BuiltinId::Join
                    | BuiltinId::Hex
                    | BuiltinId::Oct
                    | BuiltinId::Index
                    | BuiltinId::Rindex
            ) {
                for a in &mut args {
                    if self.is_overloaded(*a) {
                        let s = self.overload_to_perl_string(*a)?;
                        let nv = self.heap.alloc_str(s);
                        self.heap.release(*a);
                        *a = nv;
                    }
                }
            }
        }
        let isa_mutated_id = if !self.isa_array_ids.is_empty()
            && matches!(
                bid,
                BuiltinId::Push
                    | BuiltinId::Pop
                    | BuiltinId::Shift
                    | BuiltinId::Unshift
                    | BuiltinId::Splice
            )
        {
            args.first()
                .and_then(|v| v.as_ref_target(&self.heap).or_else(|| v.as_heap()))
                .filter(|id| self.isa_array_ids.contains(id))
        } else {
            None
        };
        if matches!(
            bid,
            BuiltinId::Chomp
                | BuiltinId::Chop
                | BuiltinId::Substr
                | BuiltinId::Sysread
                | BuiltinId::Read
                | BuiltinId::Vec
        ) {
            self.ascii_str_cache = None;
        }
        let res = builtins::call_builtin(self, bid, args.clone(), fh_val, eff_ctx);
        for a in args.drain(..) {
            if a.is_heap() {
                self.heap.release(a);
            }
        }
        if self.list_buf.is_empty() && args.capacity() > self.list_buf.capacity() {
            self.list_buf = args;
        }
        let val = res?;
        if let Some(isa_id) = isa_mutated_id {
            self.on_isa_mutated(isa_id)?;
        }
        if eff_ctx == Context::List {
            if !is_list_builtin(bid) {
                for old in self.list_buf.drain(..) {
                    self.heap.release(old);
                }
                self.heap.retain(val);
                self.list_buf.push(val);
            }
            self.list_written = true;
        }
        if bid == BuiltinId::Tie && eff_ctx == Context::Void {
            self.heap.release(val);
            self.set_reg_owned(base, dst, Value::UNDEF);
        } else {
            self.set_reg_owned(base, dst, val);
        }
        if self.has_sig_handlers && crate::platform::has_pending_signals() {
            self.dispatch_pending_signals()?;
        }
        Ok(())
    }

    #[inline(never)]
    fn coerce_sprintf_overload_args(&mut self, args: &mut [Value]) -> VmResult<()> {
        if args.len() < 2 {
            return Ok(());
        }
        if self.is_overloaded(args[0]) {
            let s = self.overload_to_perl_string(args[0])?;
            let nv = self.heap.alloc_str(s);
            self.heap.release(args[0]);
            args[0] = nv;
        }
        let fmt = args[0].to_perl_string(&self.heap, &self.interner).into_owned();
        let bytes = fmt.as_bytes();
        let mut idx = 1usize;
        let mut i = 0usize;
        while i < bytes.len() && idx < args.len() {
            if bytes[i] == b'%' {
                i += 1;
                if i < bytes.len() && bytes[i] == b'%' {
                    i += 1;
                    continue;
                }
                let mut is_vec = false;
                while i < bytes.len()
                    && matches!(bytes[i], b'-' | b'+' | b' ' | b'#' | b'0'..=b'9' | b'.' | b'*' | b'l' | b'h' | b'j' | b'z' | b't' | b'v')
                {
                    if bytes[i] == b'v' {
                        is_vec = true;
                    }
                    if bytes[i] == b'*' && idx < args.len() {
                        if self.is_overloaded(args[idx]) {
                            // `*v` separator takes string overload; width/precision `*` takes numeric overload.
                            let next_is_v = i + 1 < bytes.len() && bytes[i + 1] == b'v';
                            if next_is_v {
                                let s = self.overload_to_perl_string(args[idx])?;
                                let nv = self.heap.alloc_str(s);
                                self.heap.release(args[idx]);
                                args[idx] = nv;
                            } else {
                                let f = self.overload_to_f64(args[idx])?;
                                let nv = self.num_to_value(f);
                                self.heap.release(args[idx]);
                                args[idx] = nv;
                            }
                        }
                        idx += 1;
                    }
                    i += 1;
                }
                if i < bytes.len() && idx < args.len() {
                    let spec = bytes[i];
                    if self.is_overloaded(args[idx]) {
                        if is_vec {
                            // Preserve `version` objects for `%vd`/`%vx`/etc. so `builtin_sprintf`
                            // formats their numeric components instead of stringified ASCII bytes.
                            let is_ver = args[idx]
                                .as_blessable_or_target(&self.heap)
                                .and_then(|tid| self.heap.blessed(tid))
                                .is_some_and(|b| self.interner.resolve(b) == "version");
                            if !is_ver {
                                let s = self.overload_to_perl_string(args[idx])?;
                                let nv = self.heap.alloc_str(s);
                                self.heap.release(args[idx]);
                                args[idx] = nv;
                            }
                        } else if matches!(spec, b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'c') {
                            let f = self.overload_to_f64(args[idx])?;
                            let nv = self.num_to_value(f);
                            self.heap.release(args[idx]);
                            args[idx] = nv;
                        } else {
                            let s = self.overload_to_perl_string(args[idx])?;
                            let nv = self.heap.alloc_str(s);
                            self.heap.release(args[idx]);
                            args[idx] = nv;
                        }
                    }
                    idx += 1;
                }
            }
            i += 1;
        }
        for a in &mut args[idx..] {
            if self.is_overloaded(*a) {
                let s = self.overload_to_perl_string(*a)?;
                let nv = self.heap.alloc_str(s);
                self.heap.release(*a);
                *a = nv;
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn try_fast_substr(&mut self, fid: usize, base: usize, dst: Reg, eff_ctx: Context) -> VmResult<bool> {
        let a0 = self.list_buf[0];
        let off_v = self.list_buf[1];
        let len_v = self.list_buf.get(2).copied();
        let repl_v = self.list_buf.get(3).copied();
        let cell_and_inner = match a0.as_heap().and_then(|id| self.heap.get(id).map(|o| (id, o))) {
            Some((cid, HeapObj::ScalarCell(inner))) => (Some(cid), *inner),
            _ => (None, a0),
        };
        let mut s_sstr_buf = [0u8; 8];
        let src_info: Option<(Option<GcId>, &str)> = if let Some((b, l)) = cell_and_inner.1.as_small_str() {
            s_sstr_buf[..l].copy_from_slice(&b[..l]);
            let s = unsafe { std::str::from_utf8_unchecked(&s_sstr_buf[..l]) };
            if s.is_ascii() { Some((None, s)) } else { None }
        } else if let Some(sid) = cell_and_inner.1.as_heap() {
            if self.heap.str_is_ascii(sid) == Some(true) {
                match self.heap.get(sid) {
                    Some(HeapObj::Str(s)) => Some((Some(sid), s.as_str())),
                    _ => None,
                }
            } else {
                None
            }
        } else {
            None
        };
        let mut r_sstr_buf = [0u8; 8];
        let repl_ok: Option<&str> = match repl_v {
            None => Some(""),
            Some(rv) => {
                if let Some((b, l)) = rv.as_small_str() {
                    r_sstr_buf[..l].copy_from_slice(&b[..l]);
                    let rs = unsafe { std::str::from_utf8_unchecked(&r_sstr_buf[..l]) };
                    if rs.is_ascii() { Some(rs) } else { None }
                } else if let Some(rid) = rv.as_heap() {
                    match self.heap.get(rid) {
                        Some(HeapObj::Str(rs)) if rs.is_ascii() => Some(rs.as_str()),
                        _ => None,
                    }
                } else {
                    None
                }
            }
        };
        let (Some((str_id_opt, s)), Some(repl_str)) = (src_info, repl_ok) else {
            return Ok(false);
        };
        let total = s.len() as i64;
        let mut offset = off_v.to_i64(&self.heap);
        if offset > total || (offset < 0 && total + offset < 0) {
            return Ok(false);
        }
        if offset < 0 {
            offset = (total + offset).max(0);
        }
        let start = (offset as usize).min(s.len());
        let end = if let Some(lv) = len_v.filter(|v| v.is_defined(&self.heap)) {
            let len = lv.to_i64(&self.heap);
            if len < 0 {
                (total + len).max(start as i64) as usize
            } else {
                (start as i64 + len).min(total) as usize
            }
        } else {
            s.len()
        };
        let end = end.max(start);
        let slice_len = end - start;
        let need_slice_ret = eff_ctx != Context::Void || repl_v.is_none();
        let mut slice_sstr_buf = [0u8; 6];
        let mut slice_heap_owned: Option<String> = None;
        if need_slice_ret {
            if slice_len <= 6 {
                slice_sstr_buf[..slice_len].copy_from_slice(&s.as_bytes()[start..end]);
            } else {
                slice_heap_owned = Some(s[start..end].to_owned());
            }
        }
        let repl_len = repl_str.len();
        let can_mutate_in_place = str_id_opt.is_some_and(|sid| {
            self.heap.rc_of(sid) == 1
                || (cell_and_inner.0.is_none()
                    && self.heap.rc_of(sid) <= 3
                    && !self.subs[fid].const_str_vals.contains(&cell_and_inner.1))
        });
        let same_len_bytes = repl_v.is_some() && repl_len == slice_len;
        let mut repl_heap_owned: Option<String> = None;
        if repl_v.is_some() && !same_len_bytes {
            let mut ns = String::with_capacity(s.len() - slice_len + repl_len);
            ns.push_str(&s[..start]);
            ns.push_str(repl_str);
            ns.push_str(&s[end..]);
            repl_heap_owned = Some(ns);
        }
        let slice_val = if !need_slice_ret {
            Value::UNDEF
        } else if let Some(owned) = slice_heap_owned {
            self.heap.alloc_str(owned)
        } else {
            unsafe { Value::from_small_bytes_unchecked(&slice_sstr_buf[..slice_len]) }
        };
        if repl_v.is_some() {
            if let Some(cid) = cell_and_inner.0 {
                self.invalidate_pos_cell(cid);
            }
            if same_len_bytes {
                let rv = repl_v.unwrap();
                let mut rcopy = [0u8; 8];
                let rslice_owned = if let Some((b, l)) = rv.as_small_str() {
                    rcopy[..l].copy_from_slice(&b[..l]);
                    None
                } else {
                    Some(rv.to_perl_string(&self.heap, &self.interner).into_owned())
                };
                let rbytes: &[u8] = match rslice_owned {
                    Some(ref rs) => rs.as_bytes(),
                    None => &rcopy[..repl_len],
                };
                let mut mutated_in_place = false;
                if can_mutate_in_place {
                    if let Some(sid) = str_id_opt {
                        if let Some(HeapObj::Str(ref mut existing)) = self.heap.get_mut(sid) {
                            unsafe {
                                existing.as_bytes_mut()[start..end].copy_from_slice(rbytes);
                            }
                            mutated_in_place = true;
                        }
                    }
                }
                if !mutated_in_place {
                    let cur = cell_and_inner.1.to_perl_string(&self.heap, &self.interner).into_owned();
                    let mut ns = String::with_capacity(cur.len());
                    ns.push_str(&cur[..start]);
                    ns.push_str(unsafe { std::str::from_utf8_unchecked(rbytes) });
                    ns.push_str(&cur[end..]);
                    if let Some(cid) = cell_and_inner.0 {
                        let nv = self.heap.alloc_str(ns);
                        self.heap.cell_set(cid, nv);
                        self.heap.release(nv);
                    } else if let Some(sid) = str_id_opt {
                        if let Some(HeapObj::Str(ref mut existing)) = self.heap.get_mut(sid) {
                            *existing = ns;
                        }
                    }
                }
            } else if let Some(ns) = repl_heap_owned {
                let ns_len = ns.len();
                let mut replaced_in_place = false;
                if can_mutate_in_place {
                    if let Some(sid) = str_id_opt {
                        if let Some(HeapObj::Str(ref mut existing)) = self.heap.get_mut(sid) {
                            *existing = ns.clone();
                            replaced_in_place = true;
                        }
                        if replaced_in_place {
                            self.ascii_str_cache = Some((sid, self.heap.slot_gen(sid), ns_len));
                        }
                    }
                }
                if !replaced_in_place {
                    if let Some(cid) = cell_and_inner.0 {
                        let nv = self.heap.alloc_str(ns);
                        self.heap.cell_set(cid, nv);
                        self.heap.release(nv);
                    } else if let Some(sid) = str_id_opt {
                        let mut updated = false;
                        if let Some(HeapObj::Str(ref mut existing)) = self.heap.get_mut(sid) {
                            *existing = ns;
                            updated = true;
                        }
                        if updated {
                            self.ascii_str_cache = Some((sid, self.heap.slot_gen(sid), ns_len));
                        }
                    }
                }
            }
        }
        for a in self.list_buf.drain(..) {
            if a.is_heap() {
                self.heap.release(a);
            }
        }
        if eff_ctx == Context::List {
            self.heap.retain(slice_val);
            self.list_buf.push(slice_val);
            self.list_written = true;
        }
        self.set_reg_owned(base, dst, slice_val);
        Ok(true)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn exec_sort_list(&mut self, base: usize, cmp_reg: Reg, dst: Reg, ctx: Context) -> VmResult<()> {
        let mut items = std::mem::take(&mut self.list_buf);
        // Fast mode: 0 = custom Perl comparator, 1 = str asc, 2 = str desc, 3 = i48 asc, 4 = i48 desc.
        let mut fast_mode: u8 = if cmp_reg == u16::MAX { 1 } else { 0 };
        let mut cb = Value::UNDEF;
        let mut perl_cmp: Option<(u32, Vec<GcId>)> = None;
        if fast_mode == 0 {
            if self.a_cell == GcId(u32::MAX) {
                self.a_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::A);
                self.b_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::B);
            }
            cb = self.reg_at(base + cmp_reg as usize);
            perl_cmp = cb.as_heap().and_then(|cid| match self.heap.get(cid) {
                Some(HeapObj::Closure { func_id, upvalues, .. }) if (*func_id & 0x8000_0000) == 0 => {
                    Some((*func_id, upvalues.clone()))
                }
                _ => None,
            });
            if let Some((func_id, ref upvals)) = perl_cmp {
                if upvals.is_empty() && self.overloads.is_empty() && self.tied_scalars.is_empty() {
                    if let Some(sub) = self.subs.get(func_id as usize) {
                        let ops = &sub.ops;
                        let mut k = 0usize;
                        while k < ops.len() && matches!(ops[k], Op::SetWarnings { .. }) {
                            k += 1;
                        }
                        if k + 4 < ops.len()
                            && matches!(ops[k + 3], Op::DrainDestroys)
                            && matches!(ops[k + 4], Op::Return { src, has_val: true, from_list: false } if Some(src) == match ops[k + 2] {
                                Op::NumCmp { dst, .. } | Op::StrCmp { dst, .. } => Some(dst),
                                _ => None,
                            })
                        {
                            if let (
                                Op::LoadGlobal { dst: ra, sigil: GlobalSigil::Scalar, pkg: pa, name: na },
                                Op::LoadGlobal { dst: rb, sigil: GlobalSigil::Scalar, pkg: pb, name: nb },
                            ) = (ops[k], ops[k + 1]) {
                                let rev = if pa == SymId::MAIN && pb == SymId::MAIN && na == SymId::A && nb == SymId::B {
                                    Some(false)
                                } else if pa == SymId::MAIN && pb == SymId::MAIN && na == SymId::B && nb == SymId::A {
                                    Some(true)
                                } else {
                                    None
                                };
                                if let Some(is_rev) = rev {
                                    match ops[k + 2] {
                                        Op::NumCmp { a, b, .. } if a == ra && b == rb => {
                                            if items.iter().all(|&v| !v.is_undef() && !v.is_false_singleton() && fast_val_as_i48(v, &self.heap).is_some()) {
                                                fast_mode = if is_rev { 4 } else { 3 };
                                            }
                                        }
                                        Op::StrCmp { a, b, .. } if a == ra && b == rb => {
                                            if items.iter().all(|v| !v.is_undef()) {
                                                fast_mode = if is_rev { 2 } else { 1 };
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if fast_mode != 0 {
            items.sort_by(|&a, &b| match fast_mode {
                3 => {
                    let ia = fast_val_as_i48(a, &self.heap).unwrap_or(0);
                    let ib = fast_val_as_i48(b, &self.heap).unwrap_or(0);
                    ia.cmp(&ib)
                }
                4 => {
                    let ia = fast_val_as_i48(a, &self.heap).unwrap_or(0);
                    let ib = fast_val_as_i48(b, &self.heap).unwrap_or(0);
                    ib.cmp(&ia)
                }
                2 => {
                    let sa = a.to_perl_string(&self.heap, &self.interner);
                    let sb = b.to_perl_string(&self.heap, &self.interner);
                    sb.cmp(&sa)
                }
                _ => {
                    let sa = a.to_perl_string(&self.heap, &self.interner);
                    let sb = b.to_perl_string(&self.heap, &self.interner);
                    sa.cmp(&sb)
                }
            });
        } else {
            let mut err_out: Option<String> = None;
            items.sort_by(|&a, &b| {
                if err_out.is_some() {
                    return std::cmp::Ordering::Equal;
                }
                self.heap.cell_set(self.a_cell, a);
                self.heap.cell_set(self.b_cell, b);
                let call_res = if let Some((func_id, ref upvals_tmpl)) = perl_cmp {
                    let upvals = if upvals_tmpl.is_empty() {
                        Vec::new()
                    } else {
                        for &u in upvals_tmpl {
                            self.heap.retain_id(u);
                        }
                        self.take_upval_vec(upvals_tmpl)
                    };
                    self.exec_func(func_id, Vec::new(), upvals, Context::Scalar)
                } else {
                    self.call_value(cb, Vec::new(), Context::Scalar)
                };
                match call_res {
                    Ok(v) => {
                        if let Some(i) = v.as_inline_int() {
                            return i.cmp(&0);
                        }
                        let n = v.to_f64(&self.heap);
                        if v.is_heap() {
                            self.heap.release(v);
                        }
                        if n < 0.0 {
                            std::cmp::Ordering::Less
                        } else if n > 0.0 {
                            std::cmp::Ordering::Greater
                        } else {
                            std::cmp::Ordering::Equal
                        }
                    }
                    Err(e) => {
                        err_out = Some(e);
                        std::cmp::Ordering::Equal
                    }
                }
            });
            if let Some(e) = err_out {
                for v in items {
                    self.heap.release(v);
                }
                return Err(e);
            }
        }
        let len = items.len() as i64;
        if ctx == Context::List {
            self.list_buf = items;
            self.list_written = true;
        } else {
            for v in items {
                self.heap.release(v);
            }
        }
        self.set_reg_owned(base, dst, Value::from_i48_unchecked(len));
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_qx_op(&mut self, base: usize, dst: Reg, cmd_reg: Reg, ctx: Context) -> VmResult<()> {
        self.heap.flush_all_io();
        if self.taint_mode != 0 {
            let env_id = self.get_global_hash(SymId::MAIN, SymId::ENV);
            let has_path = match self.heap.get(env_id) {
                Some(HeapObj::Hash(m)) => m
                    .get_str("PATH")
                    .map(|v| !v.to_perl_string(&self.heap, &self.interner).is_empty())
                    .unwrap_or(false),
                _ => false,
            };
            if has_path {
                self.check_taint_op("$ENV{PATH}")?;
            }
        }
        let cmd = self.reg_at(base + cmd_reg as usize).to_perl_string(&self.heap, &self.interner).into_owned();
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        let output: std::io::Result<(i32, Vec<u8>)> = (|| {
            use std::io::Read;
            use std::os::unix::io::FromRawFd;
            use std::process::Stdio;
            // Fast path: bypass /bin/sh for simple direct-executable commands (e.g. fresh_perl / runperl)
            // with optional trailing `2>&1` and no shell metacharacters.
            #[cold]
            #[inline(never)]
            fn parse_simple_cmd(raw: &str) -> Option<(String, Vec<String>, bool)> {
                let mut s = raw.trim_matches(|c| c == ' ' || c == '\t');
                if s.is_empty() || s.contains('\n') || s.contains('\r') {
                    return None;
                }
                let mut merge_stderr = false;
                if let Some(prefix) = s.strip_suffix("2>&1") {
                    if prefix.ends_with(' ') || prefix.ends_with('\t') {
                        merge_stderr = true;
                        s = prefix.trim_end_matches(|c| c == ' ' || c == '\t');
                    } else {
                        return None;
                    }
                }
                let bytes = s.as_bytes();
                let mut i = 0;
                let mut tokens: Vec<String> = Vec::new();
                while i < bytes.len() {
                    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                        i += 1;
                    }
                    if i >= bytes.len() {
                        break;
                    }
                    let mut tok = String::new();
                    while i < bytes.len() && bytes[i] != b' ' && bytes[i] != b'\t' {
                        match bytes[i] {
                            b'\'' => {
                                i += 1;
                                let start = i;
                                while i < bytes.len() && bytes[i] != b'\'' {
                                    i += 1;
                                }
                                if i >= bytes.len() {
                                    return None;
                                }
                                tok.push_str(&s[start..i]);
                                i += 1;
                            }
                            b'"' => {
                                i += 1;
                                let start = i;
                                while i < bytes.len() && bytes[i] != b'"' {
                                    if matches!(bytes[i], b'$' | b'`' | b'\\' | b'!') {
                                        return None;
                                    }
                                    i += 1;
                                }
                                if i >= bytes.len() {
                                    return None;
                                }
                                tok.push_str(&s[start..i]);
                                i += 1;
                            }
                            b'|' | b'&' | b';' | b'<' | b'>' | b'(' | b')' | b'$' | b'`'
                            | b'\\' | b'*' | b'?' | b'[' | b']' | b'{' | b'}' | b'~' | b'#'
                            | b'=' | b'!' => {
                                return None;
                            }
                            _ => {
                                let start = i;
                                while i < bytes.len()
                                    && !matches!(
                                        bytes[i],
                                        b' ' | b'\t'
                                            | b'\''
                                            | b'"'
                                            | b'|'
                                            | b'&'
                                            | b';'
                                            | b'<'
                                            | b'>'
                                            | b'('
                                            | b')'
                                            | b'$'
                                            | b'`'
                                            | b'\\'
                                            | b'*'
                                            | b'?'
                                            | b'['
                                            | b']'
                                            | b'{'
                                            | b'}'
                                            | b'~'
                                            | b'#'
                                            | b'='
                                            | b'!'
                                    )
                                {
                                    i += 1;
                                }
                                tok.push_str(&s[start..i]);
                            }
                        }
                    }
                    tokens.push(tok);
                }
                if tokens.is_empty() {
                    return None;
                }
                let prog = tokens.remove(0);
                if !(prog.starts_with('/') || prog.starts_with("./") || prog.starts_with("../")) {
                    return None;
                }
                if !std::path::Path::new(&prog).is_file() {
                    return None;
                }
                Some((prog, tokens, merge_stderr))
            }

            let (mut child, mut reader_file): (std::process::Child, Option<std::fs::File>) =
                if let Some((prog, args, merge_stderr)) = parse_simple_cmd(&cmd) {
                    let mut cmd_obj = Command::new(&prog);
                    cmd_obj.args(&args);
                    self.apply_perl_env(&mut cmd_obj);
                    if merge_stderr {
                        let (rfd, wfd) = crate::platform::os_pipe()
                            .map_err(|e| std::io::Error::from_raw_os_error(e))?;
                        crate::platform::os_set_cloexec(rfd, true);
                        crate::platform::os_set_cloexec(wfd, true);
                        let wfd2 = match crate::platform::os_dup(wfd) {
                            Ok(fd) => {
                                crate::platform::os_set_cloexec(fd, true);
                                fd
                            }
                            Err(e) => {
                                let _ = crate::platform::os_close_fd(rfd);
                                let _ = crate::platform::os_close_fd(wfd);
                                return Err(std::io::Error::from_raw_os_error(e));
                            }
                        };
                        let rfile = unsafe { std::fs::File::from_raw_fd(rfd) };
                        cmd_obj
                            .stdout(unsafe { Stdio::from_raw_fd(wfd) })
                            .stderr(unsafe { Stdio::from_raw_fd(wfd2) });
                        match cmd_obj.spawn() {
                            Ok(ch) => (ch, Some(rfile)),
                            Err(_) => {
                                drop(rfile);
                                let mut sh = Command::new("sh");
                                sh.arg("-c").arg(&cmd).stdout(Stdio::piped());
                                self.apply_perl_env(&mut sh);
                                (sh.spawn()?, None)
                            }
                        }
                    } else {
                        cmd_obj.stdout(Stdio::piped());
                        match cmd_obj.spawn() {
                            Ok(ch) => (ch, None),
                            Err(_) => {
                                let mut sh = Command::new("sh");
                                sh.arg("-c").arg(&cmd).stdout(Stdio::piped());
                                self.apply_perl_env(&mut sh);
                                (sh.spawn()?, None)
                            }
                        }
                    }
                } else {
                    let mut cmd_obj = Command::new("sh");
                    cmd_obj.arg("-c").arg(&cmd).stdout(Stdio::piped());
                    self.apply_perl_env(&mut cmd_obj);
                    (cmd_obj.spawn()?, None)
                };
            let cpid = child.id() as i32;
            let mut out_bytes = Vec::new();
            let mut buf = [0u8; 4096];
            if let Some(ref mut rf) = reader_file {
                loop {
                    match rf.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => out_bytes.extend_from_slice(&buf[..n]),
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {
                            if self.has_sig_handlers && crate::platform::has_pending_signals() {
                                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "signal"));
                            }
                        }
                        Err(_) => break,
                    }
                }
            } else if let Some(mut stdout) = child.stdout.take() {
                loop {
                    match stdout.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => out_bytes.extend_from_slice(&buf[..n]),
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {
                            if self.has_sig_handlers && crate::platform::has_pending_signals() {
                                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "signal"));
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            let raw = loop {
                match crate::platform::os_waitpid(cpid, 0) {
                    Ok((_, st)) => {
                        std::mem::forget(child);
                        break st;
                    }
                    Err(4) => {
                        if self.has_sig_handlers && crate::platform::has_pending_signals() {
                            return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "signal"));
                        }
                    }
                    Err(_) => {
                        std::mem::forget(child);
                        break 256;
                    }
                }
            };
            Ok((raw, out_bytes))
        })();
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        if let Err(ref e) = output {
            if e.kind() == std::io::ErrorKind::Interrupted {
                self.dispatch_pending_signals()?;
            }
        }
        #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
        let output: std::io::Result<(i32, Vec<u8>)> = Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .output()
            .map(|o| (o.status.code().unwrap_or(1) << 8, o.stdout));
        match output {
            Ok((raw, stdout_bytes)) => {
                self.set_global_scalar(SymId::MAIN, SymId::CHILD_ERR, Value::from_i48_unchecked(raw as i64));
                let text = if stdout_bytes.is_ascii() {
                    unsafe { String::from_utf8_unchecked(stdout_bytes) }
                } else {
                    stdout_bytes.into_iter().map(|b| b as char).collect()
                };
                if ctx == Context::List {
                    self.list_buf.clear();
                    for line in text.split_inclusive('\n') {
                        let sv = self.heap.alloc_str(line.to_owned());
                        self.list_buf.push(sv);
                    }
                    self.list_written = true;
                    self.set_reg_owned(base, dst, Value::from_i48_unchecked(self.list_buf.len() as i64));
                } else {
                    let sv = self.heap.alloc_str(text);
                    self.set_reg_owned(base, dst, sv);
                }
            }
            Err(_) => {
                self.set_reg_owned(base, dst, Value::UNDEF);
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn eval_smartmatch(&mut self, topic: Value, pat: Value) -> VmResult<bool> {
        self.eval_smartmatch_depth(topic, pat, 0)
    }

    #[cold]
    #[inline(never)]
    fn eval_smartmatch_depth(&mut self, topic: Value, pat: Value, depth: u32) -> VmResult<bool> {
        if depth > 128 {
            return Err(self.err_at("Deep recursion on smartmatch"));
        }
        if pat.is_undef() {
            return Ok(topic.is_undef());
        }
        if let Some(tid) = pat.as_ref_target(&self.heap).or_else(|| pat.as_heap()) {
            match self.heap.get(tid) {
                Some(HeapObj::Array(arr)) => {
                    let elems = arr.clone();
                    for elem in elems {
                        if self.eval_smartmatch_depth(topic, elem, depth + 1)? {
                            return Ok(true);
                        }
                    }
                    return Ok(false);
                }
                Some(HeapObj::Hash(h)) => {
                    let k = topic.to_perl_string(&self.heap, &self.interner).into_owned();
                    return Ok(h.contains_key(&k));
                }
                Some(HeapObj::Regex(rx)) => {
                    let rx = Rc::clone(rx);
                    let s = topic.to_perl_string(&self.heap, &self.interner).into_owned();
                    return Ok(rx.find_from(&s, 0).is_some());
                }
                Some(HeapObj::Closure { .. }) => {
                    self.heap.retain(topic);
                    let r = self.call_value(pat, vec![topic], Context::Scalar)?;
                    let ok = r.is_truthy(&self.heap);
                    self.heap.release(r);
                    return Ok(ok);
                }
                _ => {}
            }
        }
        if topic.is_undef() {
            return Ok(pat.is_undef());
        }
        if (!pat.is_heap() && !pat.is_small_str()) && (!topic.is_heap() && !topic.is_small_str()) {
            return Ok(topic.to_f64(&self.heap) == pat.to_f64(&self.heap));
        }
        let ts = topic.to_perl_string(&self.heap, &self.interner);
        let ps = pat.to_perl_string(&self.heap, &self.interner);
        Ok(ts == ps)
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn exec_eval_string_op(
        &mut self,
        fidx: usize,
        fid: usize,
        ip: usize,
        base: usize,
        dst: Reg,
        src: Reg,
        ctx: Context,
        env_idx: u16,
        is_bytes: bool,
    ) -> VmResult<()> {
        let src_val = self.reg_at(base + src as usize);
        let mut code = src_val.to_perl_string(&self.heap, &self.interner).into_owned();
        if is_bytes {
            if code.chars().any(|c| (c as u32) > 0xFF) {
                return Err("Wide character in eval \"string\"\n".to_owned());
            }
        }
        if (is_bytes || !crate::stdlib::is_utf8_flagged(self, src_val))
            && code.contains("use utf8")
            && code.chars().all(|c| (c as u32) <= 0xFF)
        {
            let raw_bytes: Vec<u8> = code.chars().map(|c| c as u8).collect();
            if let Ok(decoded) = String::from_utf8(raw_bytes) {
                code = decoded;
            }
        }
        let pkg = self.frame_at(fidx).package;
        let empty = self.heap.alloc_str(String::new());
        self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, empty);
        self.heap.release(empty);
        if let Some(obj) = self.pending_die_obj.take() {
            self.heap.release(obj);
        }
        let mut env_names: Vec<(crate::ast::VarSigil, String)> = Vec::new();
        let mut env_upvals: Vec<GcId> = Vec::new();
        if env_idx != u16::MAX {
            if let Some(descs) = self.subs[fid].eval_envs.get(env_idx as usize).cloned() {
                for d in descs {
                    let sigil = match d.sigil {
                        0 => crate::ast::VarSigil::Scalar,
                        1 => crate::ast::VarSigil::Array,
                        _ => crate::ast::VarSigil::Hash,
                    };
                    let gid_opt = if let Some((gpkg, gsym)) = d.global_alias {
                        Some(match d.sigil {
                            0 => self.ensure_global_scalar_cell(gpkg, gsym),
                            1 => self.get_global_array(gpkg, gsym),
                            _ => self.get_global_hash(gpkg, gsym),
                        })
                    } else if d.is_upval {
                        self.frames[fidx].upvalues.get(d.reg_or_upval as usize).copied()
                    } else {
                        self.reg_at(base + d.reg_or_upval as usize).as_heap()
                    };
                    if let Some(gid) = gid_opt {
                        self.heap.retain_id(gid);
                        env_names.push((sigil, d.name));
                        env_upvals.push(gid);
                    }
                }
            }
        }
        let caller_utf8 = if is_bytes { false } else { self.subs[fid].uses_utf8 };
        if caller_utf8
            && !is_bytes
            && !crate::stdlib::is_utf8_flagged(self, src_val)
            && !code.is_ascii()
            && code.chars().all(|c| (c as u32) <= 0xFF)
        {
            let raw_bytes: Vec<u8> = code.chars().map(|c| c as u8).collect();
            if String::from_utf8(raw_bytes).is_err() {
                let bad_b = code.chars().find(|&c| (c as u32) >= 0x80).map(|c| c as u8).unwrap_or(0x80);
                let msg = format!(
                    "Unrecognized character \\x{:02X}; marked by <-- HERE after ... at (eval {}) line 1.\n",
                    bad_b,
                    self.eval_seq + 1
                );
                let ev = self.heap.alloc_str(msg);
                self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, ev);
                self.heap.release(ev);
                for gid in env_upvals {
                    self.heap.release_id(gid);
                }
                self.set_reg_owned(base, dst, Value::UNDEF);
                return Ok(());
            }
        }
        let p_sym = self.interner.intern("^P");
        let debug_flags = self
            .stashes
            .get(&(SymId::MAIN, p_sym))
            .copied()
            .and_then(|gid| match self.heap.get(gid) {
                Some(HeapObj::Glob(g)) => g.scalar.map(|cid| self.heap.cell_get(cid).to_i64(&self.heap)),
                _ => None,
            })
            .unwrap_or(0);
        let retain_eval_lines = (debug_flags & (0x02 | 0x20 | 0x400 | 0x800 | 0x1000)) != 0;
        let eval_num_preview = self.eval_seq + 1;
        let eval_debug_name = if retain_eval_lines {
            let ename = format!("(eval {})", eval_num_preview);
            self.populate_debug_source_lines(&ename, &code, true);
            Some(ename)
        } else {
            None
        };
        let subs_before = self.subs.len();
        let saved_live_hints = if !self.hint_snapshots.is_empty() {
            let s = self.snapshot_live_hints();
            if let Some(slot) = self.frame_hint_slot(fidx) {
                self.apply_hint_snapshot_to_live(slot);
            }
            Some(s)
        } else {
            None
        };
        let eff_ctx = self.effective_call_ctx(fidx, ip, dst, ctx);
        let prev_eval_upvals = std::mem::replace(&mut self.eval_begin_upvals, env_upvals.clone());
        let compile_res =
            self.compile_eval_str_with_env_utf8_ctx(&code, pkg, &env_names, caller_utf8, eff_ctx);
        self.eval_begin_upvals = prev_eval_upvals;
        if let Some(saved) = saved_live_hints {
            self.restore_and_release_live_hints(saved);
        }
        match compile_res {
            Ok(eval_fid) => {
                if let Some(ref ename) = eval_debug_name {
                    let defined_sub = self.subs.len() > subs_before + 1;
                    let keep_nosubs = (debug_flags & 0x800) != 0;
                    if !defined_sub && !keep_nosubs {
                        let sym_name = format!("_<{}", ename);
                        let sym = self.interner.intern(&sym_name);
                        self.stashes.remove(&(SymId::MAIN, sym));
                    }
                }
                let stop_eval = self.frames.len();
                let prev_list_written = self.list_written;
                self.list_written = false;
                let eval_res: VmResult<Value> =
                    match self.push_frame(eval_fid, Vec::new(), env_upvals, None, eff_ctx, true) {
                        Ok(()) => {
                            if let Some(top) = self.frames.last_mut() {
                                top.eval_text = Some(code);
                            }
                            let r = self.run_loop(stop_eval);
                            if r.is_err() {
                                while self.frames.len() > stop_eval {
                                    self.pop_frame();
                                }
                                while self.try_stack.last().map(|t| t.frame_depth > stop_eval).unwrap_or(false) {
                                    self.try_stack.pop();
                                }
                            }
                            r
                        }
                        Err(e) => Err(e),
                    };
                if eval_res.is_ok() && eff_ctx == Context::List {
                    self.list_written = true;
                } else {
                    self.list_written = prev_list_written;
                }
                match eval_res {
                    Ok(v) => self.set_reg_owned(base, dst, v),
                    Err(e) => {
                        if e.starts_with("\x00EXIT:") || e.starts_with("\x00LOOPCTL:") {
                            return Err(e);
                        }
                        let already_fired = std::mem::replace(&mut self.die_hook_fired, false);
                        if !already_fired && self.has_sig_handlers && !self.in_die_handler {
                            self.invoke_die_hook_for_err(&e);
                        }
                        if let Some(obj) = self.pending_die_obj.take() {
                            self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, obj);
                            self.heap.release(obj);
                        } else {
                            let ev = self.heap.alloc_str(e);
                            self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, ev);
                            self.heap.release(ev);
                        }
                        self.set_reg_owned(base, dst, Value::UNDEF);
                    }
                }
            }
            Err(e) => {
                if let Some(ref ename) = eval_debug_name {
                    let defined_sub_or_begin = self.subs.len() > subs_before || code.contains("BEGIN");
                    if (debug_flags & 0x1000) == 0 && !defined_sub_or_begin {
                        let sym_name = format!("_<{}", ename);
                        let sym = self.interner.intern(&sym_name);
                        self.stashes.remove(&(SymId::MAIN, sym));
                    }
                }
                for gid in env_upvals {
                    self.heap.release_id(gid);
                }
                let msg = format!("{}\n", e);
                if self.has_sig_handlers && !self.in_die_handler {
                    self.try_stack.push(TryFrame {
                        frame_depth: self.frames.len(),
                        push_ip: ip.saturating_sub(1),
                        catch_ip: 0,
                        dst_reg: dst,
                        local_undo_mark: self.local_undo.len(),
                        local_marks_len: self.local_marks.len(),
                        eval_ctx: eff_ctx,
                        line: self.current_line(),
                    });
                    self.invoke_die_hook_for_err(&msg);
                    self.try_stack.pop();
                }
                if let Some(obj) = self.pending_die_obj.take() {
                    self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, obj);
                    self.heap.release(obj);
                } else {
                    let ev = self.heap.alloc_str(msg);
                    self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, ev);
                    self.heap.release(ev);
                }
                self.set_reg_owned(base, dst, Value::UNDEF);
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn resolve_last_fh_value(&mut self) -> Value {
        let Some(io_id) = self.last_read_io else {
            return Value::UNDEF;
        };
        for sym in [SymId::STDOUT, SymId::STDIN, SymId::STDERR, SymId::ARGV] {
            if let Some(&gid) = self.stashes.get(&(SymId::MAIN, sym)) {
                if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
                    if g.io == Some(io_id) {
                        return self.heap.alloc_ref(gid);
                    }
                }
            }
        }
        Value::UNDEF
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn compute_caret_s(&self) -> Value {
        if let Some(f) = self.frames.last() {
            if self.interner.resolve(self.subs[f.func_id as usize].name) == "BEGIN" {
                return Value::UNDEF;
            }
        }
        if !self.try_stack.is_empty()
            || self.frames.iter().any(|f| self.subs[f.func_id as usize].is_eval)
        {
            Value::ONE
        } else {
            Value::ZERO
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn qualify_sig_handler_in_hash(&mut self, sig_name: &str, val: Value) -> Option<Value> {
        if val.as_heap().is_some_and(|id| {
            matches!(
                self.heap.get(id),
                Some(HeapObj::Closure { .. } | HeapObj::Ref(_) | HeapObj::Glob(_))
            )
        }) {
            return None;
        }
        let s = val.to_perl_string(&self.heap, &self.interner).into_owned();
        if s.is_empty()
            || s == "DEFAULT"
            || s == "IGNORE"
            || s.contains("::")
            || s.contains('\'')
        {
            return None;
        }
        let pkg_s = self.interner.resolve(self.current_package());
        let qual = format!("{}::{}", pkg_s, s);
        let qv = self.heap.alloc_str(qual);
        if self.sig_hash_id != GcId(u32::MAX) {
            self.heap.retain(qv);
            if let Some(HeapObj::Hash(m)) = self.heap.get_mut(self.sig_hash_id) {
                if let Some(old) = m.insert(sig_name.to_owned(), qv) {
                    self.heap.release(old);
                }
            } else {
                self.heap.release(qv);
            }
        }
        self.heap.release(qv);
        Some(qv)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn resolve_sig_handler_by_name(&mut self, key: &str) -> Option<Value> {
        let cb = if let Some(HeapObj::Hash(m)) = self.heap.get(self.sig_hash_id) {
            m.get_str(key).unwrap_or(Value::UNDEF)
        } else {
            Value::UNDEF
        };
        if !cb.is_defined(&self.heap) {
            return None;
        }
        if cb
            .as_heap()
            .and_then(|id| self.heap.get(id))
            .is_some_and(|o| matches!(o, HeapObj::Closure { .. }))
        {
            return Some(cb);
        }
        let s = cb.to_perl_string(&self.heap, &self.interner).into_owned();
        if s.is_empty() || s == "DEFAULT" || s == "IGNORE" {
            return None;
        }
        let clean = s.trim_start_matches("::");
        let (pkg, sub_sym) = if let Some(pos) = clean.rfind("::") {
            let p = if pos == 0 { "main" } else { &clean[..pos] };
            (self.interner.intern(p), self.interner.intern(&clean[pos + 2..]))
        } else {
            (SymId::MAIN, self.interner.intern(clean))
        };
        self.find_sub_in_pkg(pkg, sub_sym)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn try_write_tied_stderr(&mut self, data: &[u8]) -> VmResult<bool> {
        if self.in_tied_stderr {
            return Ok(false);
        }
        let io_id = self
            .stashes
            .get(&(SymId::MAIN, SymId::STDERR))
            .and_then(|&gid| match self.heap.get(gid) {
                Some(HeapObj::Glob(g)) => g.io,
                _ => None,
            });
        let Some(tie_obj) = io_id.and_then(|id| self.tied_handles.get(&id).copied()) else {
            return Ok(false);
        };
        let print_sym = self.interner.intern("PRINT");
        let s = String::from_utf8_lossy(data).into_owned();
        let sv = self.heap.alloc_str(s);
        self.heap.retain(tie_obj);
        self.in_tied_stderr = true;
        let res = self.call_tied_container_method(tie_obj, print_sym, &[sv], Context::Scalar);
        self.in_tied_stderr = false;
        self.heap.release(sv);
        self.heap.release(tie_obj);
        if let Some(r) = res {
            let v = r?;
            self.heap.release(v);
            return Ok(true);
        }
        Ok(false)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn clear_stale_tied_temp_regs(&mut self, start_idx: usize, cid: GcId) {
        let needle = Value::from_heap(cid);
        let end = self.regs.len();
        for j in start_idx..end {
            if self.regs[j] == needle {
                self.regs[j] = Value::UNDEF;
                self.heap.release_id(cid);
            }
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn array_last_idx_is_lvalue_return(&self, fid: usize, ip: usize, dst: Reg) -> bool {
        let ops = &self.subs[fid].ops;
        let mut pc = ip;
        while pc < ops.len() {
            match ops[pc] {
                Op::DrainDestroys
                | Op::ClearReg { .. }
                | Op::ClearRegs { .. }
                | Op::ClearRegsKeepStr { .. } => {
                    pc += 1;
                }
                Op::Jump { target } => {
                    if target as usize <= pc {
                        return false;
                    }
                    pc = target as usize;
                }
                Op::Return { src, has_val: true, from_list: false } => {
                    return src == dst;
                }
                _ => return false,
            }
        }
        false
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn emit_re_debug(&mut self, pat: &str, flags: RegexFlags, double_compile: bool) {
        let mut msg = String::from("Final program:\n");
        let p = pat.trim_start();
        if p.starts_with(".*") || p.starts_with(".{0,}") {
            if flags.singleline {
                msg.push_str("anchored(SBOL) implicit\n");
            } else {
                msg.push_str("anchored(MBOL) implicit\n");
            }
        }
        if double_compile {
            msg.push_str("Final program:\n");
        }
        let _ = self.write_stderr(msg.as_bytes());
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn maybe_emit_dyn_re_debug(
        &mut self,
        fid: usize,
        ip: usize,
        pat: &str,
        flags_s: &str,
        is_utf8: bool,
        flags: RegexFlags,
    ) {
        let has_code = pat.contains("(?{") || pat.contains("(??{");
        if !has_code {
            let map = self.re_debug_last_dyn.get_or_insert_with(|| Box::new(FxHashMap::default()));
            if let Some((prev_p, prev_f, prev_u)) = map.get(&(fid, ip)) {
                if prev_p == pat && prev_f == flags_s && *prev_u == is_utf8 {
                    return;
                }
            }
            map.insert((fid, ip), (pat.to_owned(), flags_s.to_owned(), is_utf8));
            self.emit_re_debug(pat, flags, false);
        } else {
            let hints_sym = self.interner.intern("^H");
            let re_eval = (self.get_global_scalar(SymId::MAIN, hints_sym).to_i64(&self.heap) & 0x0020_0000) != 0;
            self.emit_re_debug(pat, flags, re_eval || pat.contains("(??{"));
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn run_source_in_file_ctx(
        &mut self,
        source: &str,
        file_name: &str,
        pkg: SymId,
        ctx: Context,
    ) -> VmResult<Value> {
        let override_name = if file_name != "-e"
            && !file_name.starts_with('<')
            && !file_name.starts_with("(eval")
            && self.get_global_hash_opt(SymId::MAIN, SymId::INC).is_some()
        {
            self.resolve_inc_override_filename(file_name)
        } else {
            None
        };
        let eff_file = override_name.as_deref().unwrap_or(file_name);
        let p_sym = self.interner.intern("^P");
        let debug_flags = self.get_global_scalar(SymId::MAIN, p_sym).to_i64(&self.heap);
        if (debug_flags & (0x02 | 0x20 | 0x400 | 0x800 | 0x1000)) != 0 && !eff_file.starts_with('<') {
            self.populate_debug_source_lines(eff_file, source, false);
        }
        let warn_on = self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        let compiled = {
            let prog = match Parser::parse_source_partial(source) {
                Ok(p) => p,
                Err((err, partial_stmts)) => {
                    return self.handle_parse_error_with_begins(err, partial_stmts, eff_file, pkg, warn_on);
                }
            };
            let mut compiler = Compiler::new(&mut self.interner, eff_file);
            compiler.set_initial_pragmas(
                self.initial_current_sub,
                self.initial_bitwise,
                self.initial_mro_c3,
            );
            compiler.compile_program_with_warnings(&prog, pkg, warn_on)?
        };
        for w in &compiled.compile_warnings {
            let _ = self.write_stderr(w.as_bytes());
        }
        let (_, main_id) =
            self.install_compiled_program(compiled, pkg, eff_file, Some(source), true, true)?;
        if self.require_compile_hints.is_some() {
            self.restore_require_compile_hints_before_run();
        }
        self.set_global_phase("RUN");
        self.exec_func(main_id, Vec::new(), Vec::new(), ctx)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn read_inc_array_for_do(&mut self) -> VmResult<Vec<Value>> {
        let Some(inc_id) = self.get_global_array_opt(SymId::MAIN, SymId::INC) else {
            return Ok(Vec::new());
        };
        if let Some(tie_obj) = self.tied_arrays.get_live(inc_id, &self.heap) {
            self.heap.retain(tie_obj);
            let sz = match self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                Some(Ok(v)) => {
                    let n = v.to_i64(&self.heap).max(0) as usize;
                    self.heap.release(v);
                    n
                }
                Some(Err(e)) => {
                    self.heap.release(tie_obj);
                    return Err(e);
                }
                None => 0,
            };
            let mut out = Vec::with_capacity(sz);
            for i in 0..sz {
                let idx_v = Value::from_i48_unchecked(i as i64);
                match self.call_tied_container_method(tie_obj, SymId::FETCH, &[idx_v], Context::Scalar) {
                    Some(Ok(val)) => out.push(val),
                    Some(Err(e)) => {
                        for v in out {
                            self.heap.release(v);
                        }
                        self.heap.release(tie_obj);
                        return Err(e);
                    }
                    None => out.push(Value::UNDEF),
                }
            }
            self.heap.release(tie_obj);
            return Ok(out);
        }
        let raw: Vec<Value> = match self.heap.get(inc_id) {
            Some(HeapObj::Array(arr)) => arr.clone(),
            _ => return Ok(Vec::new()),
        };
        let mut out = Vec::with_capacity(raw.len());
        for v in raw {
            if let Some(cid) = v.as_heap() {
                if matches!(self.heap.get(cid), Some(HeapObj::ScalarCell(_))) {
                    match self.read_cell_maybe_tied(cid) {
                        Ok(rv) => {
                            out.push(rv);
                            continue;
                        }
                        Err(e) => {
                            for ov in out {
                                self.heap.release(ov);
                            }
                            return Err(e);
                        }
                    }
                }
            }
            self.heap.retain(v);
            out.push(v);
        }
        Ok(out)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn resolve_inc_hook_callee(&mut self, entry: Value) -> Option<Value> {
        let id = entry.as_heap()?;
        match self.heap.get(id) {
            Some(HeapObj::Closure { .. }) => Some(entry),
            Some(HeapObj::Ref(tid)) => {
                let tid = *tid;
                if let Some(pkg) = self.heap.blessed(tid) {
                    let inc_sym = self.interner.intern("INC");
                    let mro = self.linear_isa(pkg);
                    return mro.iter().find_map(|&c| self.find_sub_in_pkg(c, inc_sym));
                }
                if let Some(HeapObj::Array(arr)) = self.heap.get(tid) {
                    if let Some(&first) = arr.first() {
                        if first
                            .as_heap()
                            .and_then(|fid| self.heap.get(fid))
                            .is_some_and(|o| matches!(o, HeapObj::Closure { .. }))
                        {
                            return Some(first);
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn inc_hook_ret_is_valid(&self, ret_items: &[Value]) -> bool {
        let Some(&first) = ret_items.first() else {
            return false;
        };
        if !first.is_defined(&self.heap) {
            return false;
        }
        let Some(id) = first.as_heap() else {
            return false;
        };
        match self.heap.get(id) {
            Some(HeapObj::Closure { .. } | HeapObj::Io(_) | HeapObj::Glob(_)) => true,
            Some(HeapObj::Ref(tid)) => matches!(
                self.heap.get(*tid),
                Some(
                    HeapObj::ScalarCell(_)
                        | HeapObj::Str(_)
                        | HeapObj::Io(_)
                        | HeapObj::Glob(_)
                        | HeapObj::Closure { .. }
                )
            ),
            _ => false,
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn read_inc_hook_source_for_do(&mut self, ret_items: &[Value]) -> VmResult<String> {
        let mut out = String::new();
        let mut idx = 0usize;

        if let Some(&first) = ret_items.get(idx) {
            if let Some(tid) = first.as_ref_target(&self.heap) {
                match self.heap.get(tid) {
                    Some(HeapObj::ScalarCell(_)) => {
                        let v = self.read_cell_maybe_tied(tid)?;
                        out.push_str(&v.to_perl_string(&self.heap, &self.interner));
                        self.heap.release(v);
                        idx += 1;
                    }
                    Some(HeapObj::Str(s)) => {
                        out.push_str(s);
                        idx += 1;
                    }
                    _ => {}
                }
            }
        }

        let mut fh_lines: Option<Vec<String>> = None;
        if let Some(&item) = ret_items.get(idx) {
            let io_id_opt = item.as_heap().and_then(|id| match self.heap.get(id) {
                Some(HeapObj::Io(_)) => Some(id),
                Some(HeapObj::Glob(g)) => g.io,
                Some(HeapObj::Ref(tid)) => match self.heap.get(*tid) {
                    Some(HeapObj::Io(_)) => Some(*tid),
                    Some(HeapObj::Glob(g)) => g.io,
                    _ => None,
                },
                _ => None,
            });
            if let Some(io_id) = io_id_opt {
                let mut lines = Vec::new();
                loop {
                    let mut line = String::new();
                    let got = match self.heap.get_mut(io_id) {
                        Some(HeapObj::Io(io)) => io.read_line_into(&mut line).unwrap_or(false),
                        _ => false,
                    };
                    if got {
                        lines.push(line);
                    } else {
                        break;
                    }
                }
                fh_lines = Some(lines);
                idx += 1;
            }
        }

        if let Some(&item) = ret_items.get(idx) {
            let is_code = item
                .as_heap()
                .and_then(|id| self.heap.get(id))
                .is_some_and(|o| matches!(o, HeapObj::Closure { .. }));
            if is_code {
                let state_opt = ret_items.get(idx + 1).copied();
                let saved_topic = self.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
                self.heap.retain(saved_topic);
                if let Some(lines) = fh_lines.take() {
                    for line in lines {
                        let lv = self.heap.alloc_str(line);
                        self.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, lv);
                        self.heap.release(lv);
                        let mut call_args = vec![Value::ZERO];
                        if let Some(st) = state_opt {
                            self.heap.retain(st);
                            call_args.push(st);
                        }
                        self.heap.retain(item);
                        let res = self.call_value(item, call_args, Context::Scalar);
                        self.heap.release(item);
                        let rv = match res {
                            Ok(v) => v,
                            Err(e) => {
                                self.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, saved_topic);
                                self.heap.release(saved_topic);
                                return Err(e);
                            }
                        };
                        let keep = !rv.is_defined(&self.heap) || rv.is_truthy(&self.heap);
                        self.heap.release(rv);
                        if keep {
                            let cur = self.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
                            if cur.is_defined(&self.heap) {
                                out.push_str(&cur.to_perl_string(&self.heap, &self.interner));
                            }
                        } else {
                            break;
                        }
                    }
                } else {
                    for _ in 0..100_000 {
                        let empty = Value::from_small_str("").unwrap();
                        self.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, empty);
                        let mut call_args = vec![Value::ZERO];
                        if let Some(st) = state_opt {
                            self.heap.retain(st);
                            call_args.push(st);
                        }
                        self.heap.retain(item);
                        let res = self.call_value(item, call_args, Context::Scalar);
                        self.heap.release(item);
                        let rv = match res {
                            Ok(v) => v,
                            Err(e) => {
                                self.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, saved_topic);
                                self.heap.release(saved_topic);
                                return Err(e);
                            }
                        };
                        let keep = rv.is_truthy(&self.heap);
                        self.heap.release(rv);
                        if !keep {
                            break;
                        }
                        let cur = self.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
                        if cur.is_defined(&self.heap) {
                            out.push_str(&cur.to_perl_string(&self.heap, &self.interner));
                        }
                    }
                }
                self.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, saved_topic);
                self.heap.release(saved_topic);
            }
        }
        if let Some(lines) = fh_lines {
            for line in lines {
                out.push_str(&line);
            }
        }
        Ok(out)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn search_inc_for_file(
        &mut self,
        path_val: Value,
        p: &str,
        search_dirs: bool,
        set_in_hook: bool,
    ) -> VmResult<Result<(String, String, Option<Value>), i32>> {
        let inc_entries = self.read_inc_array_for_do()?;
        let mut last_errno: Option<i32> = None;
        for &entry in &inc_entries {
            if let Some(callee) = self.resolve_inc_hook_callee(entry) {
                let prev_hook = self.in_inc_hook;
                if set_in_hook {
                    self.in_inc_hook = true;
                }
                let saved_list = std::mem::take(&mut self.list_buf);
                let saved_lw = self.list_written;
                self.heap.retain(callee);
                self.heap.retain(entry);
                self.heap.retain(path_val);
                let res = self.call_value(callee, vec![entry, path_val], Context::List);
                self.heap.release(callee);
                let mut ret_items = std::mem::take(&mut self.list_buf);
                let lw = self.list_written;
                self.list_buf = saved_list;
                self.list_written = saved_lw;
                self.in_inc_hook = prev_hook;
                let rv = match res {
                    Ok(v) => v,
                    Err(e) => {
                        for it in ret_items {
                            self.heap.release(it);
                        }
                        for &v in &inc_entries {
                            self.heap.release(v);
                        }
                        return Err(e);
                    }
                };
                if !lw && ret_items.is_empty() && rv.is_defined(&self.heap) {
                    ret_items.push(rv);
                } else {
                    self.heap.release(rv);
                }
                if self.inc_hook_ret_is_valid(&ret_items) {
                    let src_res = self.read_inc_hook_source_for_do(&ret_items);
                    for it in ret_items {
                        self.heap.release(it);
                    }
                    let src = match src_res {
                        Ok(s) => s,
                        Err(e) => {
                            for &v in &inc_entries {
                                self.heap.release(v);
                            }
                            return Err(e);
                        }
                    };
                    self.heap.retain(entry);
                    for &v in &inc_entries {
                        self.heap.release(v);
                    }
                    return Ok(Ok((src, p.to_owned(), Some(entry))));
                }
                for it in ret_items {
                    self.heap.release(it);
                }
                continue;
            }
            if !search_dirs || !entry.is_defined(&self.heap) {
                continue;
            }
            let dir = entry.to_perl_string(&self.heap, &self.interner).into_owned();
            if dir.is_empty() {
                continue;
            }
            if dir.contains('\0') {
                if set_in_hook {
                    self.emit_nul_pathname_warning("@INC entry for require", &dir)?;
                }
                continue;
            }
            let d = dir.trim_end_matches('/');
            let full = if d.is_empty() {
                format!("/{}", p)
            } else {
                format!("{}/{}", d, p)
            };
            let full_path = std::path::Path::new(&full);
            if full_path.is_dir() {
                last_errno = Some(21); // EISDIR
                continue;
            }
            match std::fs::read(full_path) {
                Ok(bytes) => {
                    for &v in &inc_entries {
                        self.heap.release(v);
                    }
                    let reported_name = if d == "." && !p.starts_with("./") && !p.starts_with('/') {
                        p.to_owned()
                    } else {
                        full
                    };
                    return Ok(Ok((self.decode_require_source_bytes(&bytes), reported_name, None)));
                }
                Err(e) => {
                    if let Some(raw) = e.raw_os_error() {
                        if raw != 2 {
                            last_errno = Some(raw);
                        }
                    }
                }
            }
        }
        for &v in &inc_entries {
            self.heap.release(v);
        }
        Ok(Err(last_errno.unwrap_or(2)))
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn exec_do_file_op(
        &mut self,
        fidx: usize,
        fid: usize,
        ip: usize,
        base: usize,
        dst: Reg,
        path_reg: Reg,
        ctx: Context,
    ) -> VmResult<()> {
        let promoted_list = ctx == Context::Scalar
            && matches!(self.subs[fid].ops.get(ip), Some(Op::PushList { src }) if *src == dst);
        let eff_ctx = if promoted_list { Context::List } else { ctx };
        let path_val = self.reg_at(base + path_reg as usize);
        let is_ref = path_val.as_heap().is_some_and(|id| {
            matches!(
                self.heap.get(id),
                Some(
                    HeapObj::Ref(_)
                        | HeapObj::Closure { .. }
                        | HeapObj::Io(_)
                        | HeapObj::Glob(_)
                        | HeapObj::Array(_)
                        | HeapObj::Hash(_)
                )
            )
        });
        let p = path_val.to_perl_string(&self.heap, &self.interner).into_owned();
        if !path_val.is_defined(&self.heap) || p.is_empty() {
            return Err(self.err_at("Missing or undefined argument to do"));
        }
        if p.contains('\0') {
            self.emit_nul_pathname_warning("pathname for do", &p)?;
            let empty = Value::from_small_str("").unwrap();
            self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, empty);
            crate::builtins::set_os_errno(self, 2);
            self.set_reg_owned(base, dst, Value::UNDEF);
            return Ok(());
        }
        let is_explicit = !is_ref && (p.starts_with('/') || p.starts_with("./") || p.starts_with("../"));
        let found: Result<(String, String, Option<Value>), i32> = if is_explicit {
            let path = std::path::Path::new(&p);
            if path.is_dir() {
                Err(21) // EISDIR
            } else {
                match std::fs::read(path) {
                    Ok(bytes) => Ok((decode_perl_source_bytes(&bytes), p.clone(), None)),
                    Err(e) => {
                        let direct_eno = e.raw_os_error().unwrap_or(2);
                        match self.search_inc_for_file(path_val, &p, false, false) {
                            Ok(Ok(hit)) => Ok(hit),
                            Ok(Err(_)) => Err(direct_eno),
                            Err(hook_err) => {
                                let ev = self.heap.alloc_str(hook_err);
                                self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, ev);
                                self.heap.release(ev);
                                self.set_reg_owned(base, dst, Value::UNDEF);
                                return Ok(());
                            }
                        }
                    }
                }
            }
        } else {
            match self.search_inc_for_file(path_val, &p, !is_ref, false) {
                Ok(res) => res,
                Err(hook_err) => {
                    let ev = self.heap.alloc_str(hook_err);
                    self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, ev);
                    self.heap.release(ev);
                    self.set_reg_owned(base, dst, Value::UNDEF);
                    return Ok(());
                }
            }
        };
        match found {
            Ok((src, file_name, hook_entry)) => {
                if let Some(entry) = hook_entry {
                    if !self.has_inc(&p) {
                        self.set_inc(&p, entry);
                    }
                    self.heap.release(entry);
                }
                let saved_list = if promoted_list {
                    Some(std::mem::take(&mut self.list_buf))
                } else {
                    None
                };
                let saved_hints = self.save_and_clear_live_hints();
                let run_res = self.run_source_in_file_ctx(&src, &file_name, self.frame_at(fidx).package, eff_ctx);
                self.restore_and_release_live_hints(saved_hints);
                match run_res {
                    Ok(v) => {
                        let empty = Value::from_small_str("").unwrap();
                        self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, empty);
                        let v = if v.as_heap().is_some_and(|id| matches!(self.heap.get(id), Some(HeapObj::LvalueElem { .. }))) {
                            let dv = self.deref_lvalue_elem(v);
                            self.heap.retain(dv);
                            self.heap.release(v);
                            dv
                        } else {
                            v
                        };
                        if let Some(mut prefix) = saved_list {
                            if self.list_written {
                                prefix.extend(self.list_buf.drain(..));
                                self.list_buf = prefix;
                                self.heap.release(v);
                            } else {
                                prefix.push(v);
                                self.list_buf = prefix;
                                self.list_written = true;
                            }
                            self.frames[fidx].ip = ip + 1;
                            self.set_reg_owned(base, dst, Value::UNDEF);
                        } else {
                            self.set_reg_owned(base, dst, v);
                        }
                    }
                    Err(e) if e.starts_with("\x00EXIT:") => {
                        if let Some(prefix) = saved_list {
                            for pv in prefix {
                                self.heap.release(pv);
                            }
                        }
                        return Err(e);
                    }
                    Err(e) => {
                        if let Some(prefix) = saved_list {
                            for pv in self.list_buf.drain(..) {
                                self.heap.release(pv);
                            }
                            self.list_buf = prefix;
                        }
                        let ev = self.heap.alloc_str(e);
                        self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, ev);
                        self.heap.release(ev);
                        self.set_reg_owned(base, dst, Value::UNDEF);
                    }
                }
            }
            Err(eno) => {
                let empty = Value::from_small_str("").unwrap();
                self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, empty);
                crate::builtins::set_os_errno(self, eno);
                self.set_reg_owned(base, dst, Value::UNDEF);
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_require_module_op(
        &mut self,
        fidx: usize,
        base: usize,
        dst: Reg,
        spec_reg: Reg,
        req_flags: u8,
    ) -> VmResult<()> {
        let is_bareword = (req_flags & 1) != 0;
        let bypass_override = (req_flags & 2) != 0;
        let raw_val = self.reg_at(base + spec_reg as usize);
        // Check `CORE::GLOBAL::require` override first (unless called as `CORE::require`)
        if !bypass_override {
            let cg_pkg = self.interner.intern("CORE::GLOBAL");
            let req_sym = self.interner.intern("require");
            if let Some(override_fn) = self.find_sub_in_pkg(cg_pkg, req_sym) {
                self.heap.retain(raw_val);
                let res = self.call_value(override_fn, vec![raw_val], Context::Scalar)?;
                self.set_reg_owned(base, dst, res);
                return Ok(());
            }
        }
        if !is_bareword && !raw_val.is_defined(&self.heap) {
            return Err(self.err_at("Missing or undefined argument to require"));
        }
        // Numeric `require $ver` (e.g. `require 5.005_63`, `require 10.2`): version check per Perl 5.
        if !is_bareword
            && (raw_val.is_inline_int()
                || raw_val.is_float()
                || raw_val
                    .as_heap()
                    .and_then(|id| self.heap.get(id))
                    .is_some_and(|o| matches!(o, HeapObj::BigInt(_))))
        {
            let v = raw_val.to_f64(&self.heap);
            let major = v.trunc().max(0.0) as u64;
            let frac = (v - major as f64).abs();
            let total_millionths = (frac * 1_000_000.0).round() as u64;
            let minor = total_millionths / 1000;
            let patch = total_millionths % 1000;
            if (major, minor, patch) > (5, 40, 0) {
                return Err(format!(
                    "Perl v{}.{}.{} required--this is only v5.40.0, stopped at {} line {}.\n",
                    major,
                    minor,
                    patch,
                    self.current_file(),
                    self.current_line()
                ));
            }
            self.set_reg_owned(base, dst, Value::ONE);
            return Ok(());
        }
        let spec = raw_val.to_perl_string(&self.heap, &self.interner).into_owned();
        if !is_bareword && spec.is_empty() {
            return Err(self.err_at("Missing or undefined argument to require"));
        }
        if !is_bareword && spec.contains('\0') {
            self.emit_nul_pathname_warning("pathname for require", &spec)?;
            let escaped = escape_nul_for_msg(&spec);
            return Err(format!(
                "Can't locate {}: No such file or directory at {} line {}.\n",
                escaped,
                self.current_file(),
                self.current_line()
            ));
        }
        let failed_key = if is_bareword {
            format!("{}.pm", spec.replace("::", "/"))
        } else {
            spec.clone()
        };
        if self.is_inc_failed(&failed_key) {
            return Err(format!(
                "Attempt to reload {} aborted.\nCompilation failed in require at {} line {}.\n",
                failed_key,
                self.current_file(),
                self.current_line()
            ));
        }
        let is_explicit = !is_bareword && (spec.starts_with('/') || spec.starts_with("./") || spec.starts_with("../"));
        if is_explicit {
            if self.has_inc(&spec) {
                self.set_reg_owned(base, dst, Value::ONE);
                return Ok(());
            }
            let path = std::path::Path::new(&spec);
            if path.is_file() {
                let bytes = match std::fs::read(&spec) {
                    Ok(b) => b,
                    Err(e) => {
                        let os_msg = os_error_message(&e);
                        return Err(format!(
                            "Can't locate {}: {} at {} line {}.\n",
                            spec,
                            os_msg,
                            self.current_file(),
                            self.current_line()
                        ));
                    }
                };
                let src = self.decode_require_source_bytes(&bytes);
                let saved_hints = self.save_and_clear_live_hints();
                let res = self.run_source_in_file(&src, &spec, self.frame_at(fidx).package);
                self.restore_and_release_live_hints(saved_hints);
                let v = res?;
                let pv = self.heap.alloc_str(spec.clone());
                self.set_inc(&spec, pv);
                self.heap.release(pv);
                self.set_reg_owned(base, dst, v);
                return Ok(());
            }
            match self.search_inc_for_file(raw_val, &spec, false, true)? {
                Ok((src, file_name, hook_entry)) => {
                    if let Some(entry) = hook_entry {
                        if !self.has_inc(&spec) {
                            self.set_inc(&spec, entry);
                        }
                        self.heap.release(entry);
                    } else {
                        let pv = self.heap.alloc_str(file_name.clone());
                        self.set_inc(&spec, pv);
                        self.heap.release(pv);
                    }
                    let saved_hints = self.save_and_clear_live_hints();
                    let res = self.run_source_in_file(&src, &file_name, self.frame_at(fidx).package);
                    self.restore_and_release_live_hints(saved_hints);
                    let v = res?;
                    if !v.is_truthy(&self.heap) {
                        self.remove_inc(&spec);
                        self.heap.release(v);
                        return Err(format!(
                            "{} did not return a true value at {} line {}.\n",
                            spec,
                            self.current_file(),
                            self.current_line()
                        ));
                    }
                    self.set_reg_owned(base, dst, v);
                    return Ok(());
                }
                Err(_) => {
                    return Err(format!(
                        "Can't locate {} at {} line {}.\n",
                        spec,
                        self.current_file(),
                        self.current_line()
                    ));
                }
            }
        } else if !is_bareword {
            // Non-bareword string require (e.g. `require $file` or `require 'No/Such.pm'`):
            // try native module only when `.pm`, else search @INC in order for literal filename `spec`.
            if let Some(stem) = spec.strip_suffix(".pm") {
                self.warn_inc_nul_entries()?;
                let mod_name = stem.replace('/', "::");
                stdlib::require_module(self, &mod_name)?;
                self.set_reg_owned(base, dst, Value::ONE);
            } else if spec == "Config_heavy.pl" {
                stdlib::require_module(self, "Config")?;
                let pv = self.heap.alloc_str("<native:Config_heavy.pl>".to_owned());
                self.set_inc(&spec, pv);
                self.heap.release(pv);
                self.set_reg_owned(base, dst, Value::ONE);
            } else if self.has_inc(&spec) {
                self.set_reg_owned(base, dst, Value::ONE);
            } else {
                match self.search_inc_for_file(raw_val, &spec, true, true)? {
                    Ok((src, file_name, hook_entry)) => {
                        if let Some(entry) = hook_entry {
                            if !self.has_inc(&spec) {
                                self.set_inc(&spec, entry);
                            }
                            self.heap.release(entry);
                        } else {
                            let pv = self.heap.alloc_str(file_name.clone());
                            self.set_inc(&spec, pv);
                            self.heap.release(pv);
                        }
                        let saved_hints = self.save_and_clear_live_hints();
                        let res = self.run_source_in_file(&src, &file_name, self.frame_at(fidx).package);
                        self.restore_and_release_live_hints(saved_hints);
                        let v = res?;
                        if !v.is_truthy(&self.heap) {
                            self.remove_inc(&spec);
                            self.heap.release(v);
                            return Err(format!(
                                "{} did not return a true value at {} line {}.\n",
                                spec,
                                self.current_file(),
                                self.current_line()
                            ));
                        }
                        self.set_reg_owned(base, dst, v);
                    }
                    Err(eno) => {
                        if let Some(path) = stdlib::find_file_in_inc(self, &spec) {
                            let bytes = match std::fs::read(&path) {
                                Ok(b) => b,
                                Err(e) => {
                                    let os_msg = os_error_message(&e);
                                    return Err(format!(
                                        "Can't locate {}: {} at {} line {}.\n",
                                        spec,
                                        os_msg,
                                        self.current_file(),
                                        self.current_line()
                                    ));
                                }
                            };
                            let src = self.decode_require_source_bytes(&bytes);
                            let pv = self.heap.alloc_str(path.clone());
                            self.set_inc(&spec, pv);
                            self.heap.release(pv);
                            let saved_hints = self.save_and_clear_live_hints();
                            let res = self.run_source_in_file(&src, &path, self.frame_at(fidx).package);
                            self.restore_and_release_live_hints(saved_hints);
                            let v = res?;
                            self.set_reg_owned(base, dst, v);
                        } else {
                            return Err(self.format_require_cant_locate_error(&spec, eno));
                        }
                    }
                }
            }
        } else {
            self.warn_inc_nul_entries()?;
            stdlib::require_module(self, &spec)?;
            self.set_reg_owned(base, dst, Value::ONE);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_int_cmp_op(&mut self, base: usize, dst: Reg, a: Reg, b: Reg, kind: u8) {
        let ia = self.val_to_i64_wrapping(self.reg_at(base + a as usize));
        let ib = self.val_to_i64_wrapping(self.reg_at(base + b as usize));
        let out = match kind {
            0 => if ia == ib { Value::ONE } else { Value::FALSE },
            1 => if ia != ib { Value::ONE } else { Value::FALSE },
            2 => if ia < ib { Value::ONE } else { Value::FALSE },
            3 => if ia <= ib { Value::ONE } else { Value::FALSE },
            4 => if ia > ib { Value::ONE } else { Value::FALSE },
            5 => if ia >= ib { Value::ONE } else { Value::FALSE },
            _ => Value::from_i48_unchecked(ia.cmp(&ib) as i64),
        };
        self.set_reg_owned(base, dst, out);
    }

    #[cold]
    #[inline(never)]
    fn exec_neg_int_op(&mut self, base: usize, dst: Reg, src: Reg) {
        let v = self.reg_at(base + src as usize);
        if (v.is_small_str() || matches!(v.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_))))
            && !v.looks_like_number(&self.heap)
        {
            let s = v.to_perl_string(&self.heap, &self.interner).into_owned();
            let neg_str = if let Some(rest) = s.strip_prefix('+') {
                if rest.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                    Some(format!("-{}", rest))
                } else { None }
            } else if let Some(rest) = s.strip_prefix('-') {
                if rest.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                    Some(format!("+{}", rest))
                } else { None }
            } else if s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') {
                Some(format!("-{}", s))
            } else {
                None
            };
            if let Some(ns) = neg_str {
                let nv = self.heap.alloc_str(ns);
                self.set_reg_owned(base, dst, nv);
                return;
            }
        }
        let i = self.val_to_i64_wrapping(v);
        let r = Value::from_i64(0i64.wrapping_sub(i), &mut self.heap);
        self.set_reg_owned(base, dst, r);
    }

    #[cold]
    #[inline(never)]
    fn clear_glob_io(&mut self, pkg: SymId, name: SymId) {
        if let Some(&gid) = self.stashes.get(&(pkg, name)) {
            let old = if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
                g.io.take()
            } else {
                None
            };
            if let Some(oid) = old {
                self.heap.release_id(oid);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn sync_argv_io_cache(&mut self, io_opt: Option<GcId>) {
        if let Some(old) = self.argv_io.take() {
            self.heap.release_id(old);
        }
        if let Some(id) = io_opt {
            self.heap.retain_id(id);
            self.argv_io = Some(id);
        }
    }

    /// Fast `$/ = "\n"` reader for `<>` writing directly into a caller-reused `String`.
    fn read_argv_line_into(&mut self, dst: &mut String) -> bool {
        let mut just_closed_eof = false;
        let mut carry_lineno: u64 = 0;
        if let Some(io_id) = self.get_std_io(SymId::ARGV).filter(|&id| {
            !matches!(self.heap.get(id), Some(HeapObj::Io(io)) if matches!(io.inner, IoInner::Closed))
        }) {
            let res = if let Some(HeapObj::Io(io)) = self.heap.get_mut(io_id) {
                let ok = io.read_line_into(dst).unwrap_or(false);
                let ln = io.lineno;
                (ok, ln)
            } else {
                (false, 0)
            };
            if res.0 {
                self.sync_argv_io_cache(Some(io_id));
                self.heap.cell_set(self.lineno_cell, Value::from_i48_unchecked(res.1 as i64));
                return true;
            }
            carry_lineno = res.1;
            let argvout_sym = self.interner.intern("ARGVOUT");
            if let Some(out_id) = self.get_std_io(argvout_sym) {
                self.commit_pending_inplace_for(out_id);
                if self.selected_fh == Some(out_id) {
                    self.selected_fh = None;
                }
                self.clear_glob_io(SymId::MAIN, argvout_sym);
            }
            self.clear_glob_io(SymId::MAIN, SymId::ARGV);
            self.sync_argv_io_cache(None);
            just_closed_eof = true;
        }
        if let Some(s) = self.read_argv_record_inner(Some("\n"), just_closed_eof, carry_lineno, false) {
            *dst = s;
            return true;
        }
        false
    }

    /// Read next record from `<>` or `<<>>` (reads files shifted from `@ARGV`, or `STDIN` if `@ARGV` is empty).
    #[cold]
    #[inline(never)]
    fn read_argv_record_mode(&mut self, irs: Option<&str>, double_diamond: bool) -> Option<String> {
        self.read_argv_record_inner(irs, false, 0, double_diamond)
    }

    #[cold]
    #[inline(never)]
    pub fn check_argv_eof(&mut self) -> bool {
        let mut just_closed_eof = false;
        let mut carry_lineno = 0u64;
        loop {
            if let Some(io_id) = self.get_std_io(SymId::ARGV).filter(|&id| {
                !matches!(self.heap.get(id), Some(HeapObj::Io(io)) if matches!(io.inner, IoInner::Closed))
            }) {
                let (at_eof, ln) = match self.heap.get_mut(io_id) {
                    Some(HeapObj::Io(io)) => (io.is_at_eof(), io.lineno),
                    _ => (true, 0),
                };
                if !at_eof {
                    return false;
                }
                carry_lineno = ln;
                let argvout_sym = self.interner.intern("ARGVOUT");
                if let Some(out_id) = self.get_std_io(argvout_sym) {
                    self.commit_pending_inplace_for(out_id);
                    if self.selected_fh == Some(out_id) {
                        self.selected_fh = None;
                    }
                    self.clear_glob_io(SymId::MAIN, argvout_sym);
                }
                self.clear_glob_io(SymId::MAIN, SymId::ARGV);
                self.sync_argv_io_cache(None);
                just_closed_eof = true;
            }
            let next_val = self.get_global_array_opt(SymId::MAIN, SymId::ARGV).and_then(|aid| {
                if let Some(HeapObj::Array(a)) = self.heap.get_mut(aid) {
                    if !a.is_empty() {
                        Some(a.remove(0))
                    } else {
                        None
                    }
                } else {
                    None
                }
            });
            let Some(pv_raw) = next_val else {
                if just_closed_eof {
                    return true;
                }
                if let Some(stdin_id) = self.get_std_io(SymId::STDIN) {
                    let dash = self.heap.alloc_str("-".to_owned());
                    self.set_global_scalar(SymId::MAIN, SymId::ARGV, dash);
                    self.heap.release(dash);
                    self.set_glob_io(SymId::MAIN, SymId::ARGV, stdin_id);
                    self.sync_argv_io_cache(Some(stdin_id));
                    continue;
                }
                return true;
            };
            let path = pv_raw.to_perl_string(&self.heap, &self.interner).into_owned();
            self.heap.release(pv_raw);
            let pv = self.heap.alloc_str(path.clone());
            self.set_global_scalar(SymId::MAIN, SymId::ARGV, pv);
            self.heap.release(pv);
            if path == "-" {
                if let Some(stdin_id) = self.get_std_io(SymId::STDIN) {
                    if carry_lineno > 0 {
                        if let Some(HeapObj::Io(io)) = self.heap.get_mut(stdin_id) {
                            io.lineno = carry_lineno;
                        }
                    }
                    self.set_glob_io(SymId::MAIN, SymId::ARGV, stdin_id);
                    self.sync_argv_io_cache(Some(stdin_id));
                    continue;
                }
            }
            if !path.is_empty() {
                if let Ok(f) = std::fs::File::open(&path) {
                    let mut io = IoObj::from_file(f, path, "<".to_owned());
                    io.lineno = carry_lineno;
                    let io_id = self.heap.alloc(HeapObj::Io(Box::new(io)));
                    self.set_glob_io(SymId::MAIN, SymId::ARGV, io_id);
                    self.sync_argv_io_cache(Some(io_id));
                    self.heap.release_id(io_id);
                    continue;
                }
            }
            just_closed_eof = true;
        }
    }

    #[cold]
    #[inline(never)]
    fn commit_pending_inplace_for(&mut self, target_out_id: GcId) {
        let Some(pos) = self.pending_inplace.iter().rposition(|e| e.0 == target_out_id) else {
            return;
        };
        let entry = self.pending_inplace.remove(pos);
        #[cfg(not(target_arch = "wasm32"))]
        let (out_id, orig_path, tmp_out, bak_opt, perms_opt) = entry;
        #[cfg(target_arch = "wasm32")]
        let (out_id, orig_path, tmp_out, bak_opt) = entry;
        if let Some(HeapObj::Io(io)) = self.heap.get_mut(out_id) {
            let _ = io.close_io();
        }
        if self.is_forked_child {
            return;
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(perms) = perms_opt {
            let _ = std::fs::set_permissions(&tmp_out, perms);
        }
        let ln_chunk = {
            let ln = self.heap.cell_get(self.lineno_cell).to_i64(&self.heap);
            if ln > 0 { format!(", <> line {}", ln) } else { String::new() }
        };
        if let Some(bak_path) = bak_opt {
            if let Err(e) = std::fs::rename(&orig_path, &bak_path) {
                let _ = std::fs::remove_file(&tmp_out);
                let msg = format!(
                    "Can't rename {} to {}: {}, skipping file at {} line {}{}.\n",
                    orig_path,
                    bak_path,
                    e,
                    self.current_file(),
                    self.current_line(),
                    ln_chunk
                );
                let _ = self.write_stderr(msg.as_bytes());
                return;
            }
        }
        if let Err(e) = std::fs::rename(&tmp_out, &orig_path) {
            let _ = std::fs::remove_file(&tmp_out);
            let err_line = self.inplace_commit_line();
            let msg = format!(
                "Cannot complete in-place edit of {}: failed to rename {} to {}: {} at {} line {}{}.\n",
                orig_path,
                tmp_out,
                orig_path,
                e,
                self.current_file(),
                err_line,
                ln_chunk
            );
            let _ = self.write_stderr(msg.as_bytes());
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn inplace_commit_line(&self) -> u32 {
        if let Some(f) = self.frames.last() {
            let sub = &self.subs[f.func_id as usize];
            let cur_ip = f.ip.saturating_sub(1);
            for (j, op) in sub.ops.iter().enumerate().skip(cur_ip + 1) {
                if let Op::Jump { target } = *op {
                    if (target as usize) <= cur_ip {
                        let mut idx = j;
                        while idx > cur_ip {
                            idx -= 1;
                            if !matches!(
                                sub.ops[idx],
                                Op::Jump { .. } | Op::PopLocalMark | Op::Nop
                            ) {
                                if let Some(&ln) = sub.lines.get(idx) {
                                    if ln > 0 {
                                        return ln;
                                    }
                                }
                                break;
                            }
                        }
                        break;
                    }
                }
            }
        }
        self.current_line()
    }

    #[cold]
    #[inline(never)]
    fn commit_pending_inplace(&mut self) {
        let entries = std::mem::take(&mut self.pending_inplace);
        let ln_chunk = {
            let ln = self.heap.cell_get(self.lineno_cell).to_i64(&self.heap);
            if ln > 0 { format!(", <> line {}", ln) } else { String::new() }
        };
        for entry in entries.into_iter().rev() {
            #[cfg(not(target_arch = "wasm32"))]
            let (out_id, orig_path, tmp_out, bak_opt, perms_opt) = entry;
            #[cfg(target_arch = "wasm32")]
            let (out_id, orig_path, tmp_out, bak_opt) = entry;
            if self.selected_fh == Some(out_id) {
                self.selected_fh = None;
            }
            if let Some(HeapObj::Io(io)) = self.heap.get_mut(out_id) {
                let _ = io.close_io();
            }
            if self.is_forked_child {
                continue;
            }
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(perms) = perms_opt {
                let _ = std::fs::set_permissions(&tmp_out, perms);
            }
            if let Some(bak_path) = bak_opt {
                if let Err(e) = std::fs::rename(&orig_path, &bak_path) {
                    let _ = std::fs::remove_file(&tmp_out);
                    let msg = format!(
                        "Can't rename {} to {}: {}, skipping file at {} line {}{}.\n",
                        orig_path,
                        bak_path,
                        e,
                        self.current_file(),
                        self.current_line(),
                        ln_chunk
                    );
                    let _ = self.write_stderr(msg.as_bytes());
                    continue;
                }
            }
            if let Err(e) = std::fs::rename(&tmp_out, &orig_path) {
                let _ = std::fs::remove_file(&tmp_out);
                let msg = format!(
                    "Cannot complete in-place edit of {}: failed to rename {} to {}: {} at {} line {}{}.\n",
                    orig_path,
                    tmp_out,
                    orig_path,
                    e,
                    self.current_file(),
                    self.current_line(),
                    ln_chunk
                );
                let _ = self.write_stderr(msg.as_bytes());
            }
        }
        let argvout_sym = self.interner.intern("ARGVOUT");
        self.clear_glob_io(SymId::MAIN, argvout_sym);
    }

    #[cold]
    #[inline(never)]
    fn abort_pending_inplace(&mut self) {
        let entries = std::mem::take(&mut self.pending_inplace);
        for entry in entries {
            let out_id = entry.0;
            let tmp_out = entry.2;
            if self.selected_fh == Some(out_id) {
                self.selected_fh = None;
            }
            if let Some(HeapObj::Io(io)) = self.heap.get_mut(out_id) {
                let _ = io.close_io();
            }
            if !self.is_forked_child {
                let _ = std::fs::remove_file(&tmp_out);
            }
        }
        let argvout_sym = self.interner.intern("ARGVOUT");
        self.clear_glob_io(SymId::MAIN, argvout_sym);
    }

    #[cold]
    #[inline(never)]
    fn open_argv_inplace(&mut self, path: &str, ext: &str) -> bool {
        let no_backup = ext.is_empty() || ext == "*";
        let bak_opt = if no_backup {
            None
        } else if ext.contains('*') {
            Some(ext.replace('*', path))
        } else {
            Some(format!("{}{}", path, ext))
        };
        let seq = self.pending_inplace.len();
        let tmp_out = format!("{}.perlrs.tmpout.{}.{}", path, crate::platform::process_id(), seq);
        #[cfg(not(target_arch = "wasm32"))]
        let orig_perms = std::fs::metadata(path).ok().map(|m| m.permissions());
        if let (Ok(in_f), Ok(out_f)) = (std::fs::File::open(path), std::fs::File::create(&tmp_out)) {
            let in_id = self.heap.alloc(HeapObj::Io(Box::new(IoObj::from_file(in_f, path.to_owned(), "<".to_owned()))));
            let out_io = IoObj::from_file(out_f, tmp_out.clone(), ">".to_owned());
            let out_id = self.heap.alloc(HeapObj::Io(Box::new(out_io)));
            self.set_glob_io(SymId::MAIN, SymId::ARGV, in_id);
            self.sync_argv_io_cache(Some(in_id));
            self.heap.release_id(in_id);
            let argvout_sym = self.interner.intern("ARGVOUT");
            self.set_glob_io(SymId::MAIN, argvout_sym, out_id);
            self.heap.release_id(out_id);
            self.selected_fh = Some(out_id);
            #[cfg(not(target_arch = "wasm32"))]
            self.pending_inplace.push((out_id, path.to_owned(), tmp_out, bak_opt, orig_perms));
            #[cfg(target_arch = "wasm32")]
            self.pending_inplace.push((out_id, path.to_owned(), tmp_out, bak_opt));
            return true;
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn read_argv_record_inner(&mut self, irs: Option<&str>, mut just_closed_eof: bool, mut carry_lineno: u64, double_diamond: bool) -> Option<String> {
        loop {
            if let Some(io_id) = self.get_std_io(SymId::ARGV).filter(|&id| {
                !matches!(self.heap.get(id), Some(HeapObj::Io(io)) if matches!(io.inner, IoInner::Closed))
            }) {
                let res = if let Some(HeapObj::Io(io)) = self.heap.get_mut(io_id) {
                    let r = io.read_record(irs).unwrap_or(None);
                    let ln = io.lineno;
                    (r, ln)
                } else {
                    (None, 0)
                };
                if let Some(line) = res.0 {
                    self.sync_argv_io_cache(Some(io_id));
                    let lno = Value::from_i64(res.1 as i64, &mut self.heap);
                    self.set_global_scalar(SymId::MAIN, SymId::INPUT_LINE_NO, lno);
                    return Some(line);
                }
                carry_lineno = res.1;
                let argvout_sym = self.interner.intern("ARGVOUT");
                if let Some(out_id) = self.get_std_io(argvout_sym) {
                    self.commit_pending_inplace_for(out_id);
                    if self.selected_fh == Some(out_id) {
                        self.selected_fh = None;
                    }
                    self.clear_glob_io(SymId::MAIN, argvout_sym);
                }
                self.clear_glob_io(SymId::MAIN, SymId::ARGV);
                self.sync_argv_io_cache(None);
                just_closed_eof = true;
            }

            // Shift next filename directly from live `@ARGV`
            let next_val = self.get_global_array_opt(SymId::MAIN, SymId::ARGV).and_then(|aid| {
                if let Some(HeapObj::Array(a)) = self.heap.get_mut(aid) {
                    if !a.is_empty() {
                        Some(a.remove(0))
                    } else {
                        None
                    }
                } else {
                    None
                }
            });

            let Some(pv_raw) = next_val else {
                if just_closed_eof {
                    return None;
                }
                if let Some(stdin_id) = self.get_std_io(SymId::STDIN) {
                    let dash = self.heap.alloc_str("-".to_owned());
                    self.set_global_scalar(SymId::MAIN, SymId::ARGV, dash);
                    self.heap.release(dash);
                    self.set_glob_io(SymId::MAIN, SymId::ARGV, stdin_id);
                    self.sync_argv_io_cache(Some(stdin_id));
                    continue;
                }
                return None;
            };

            let path = pv_raw.to_perl_string(&self.heap, &self.interner).into_owned();
            self.heap.release(pv_raw);
            let pv = self.heap.alloc_str(path.clone());
            self.set_global_scalar(SymId::MAIN, SymId::ARGV, pv);
            self.heap.release(pv);

            if !double_diamond && path == "-" {
                if let Some(stdin_id) = self.get_std_io(SymId::STDIN) {
                    if carry_lineno > 0 {
                        if let Some(HeapObj::Io(io)) = self.heap.get_mut(stdin_id) {
                            io.lineno = carry_lineno;
                        }
                    }
                    self.set_glob_io(SymId::MAIN, SymId::ARGV, stdin_id);
                    self.sync_argv_io_cache(Some(stdin_id));
                    continue;
                }
            }

            // Support `-i[ext]` / `$^I` in-place editing (including `*` prefix/infix pattern; bare `*` = no backup)
            let inplace_sym = self.interner.intern("^I");
            let caret_i = self.get_global_scalar(SymId::MAIN, inplace_sym);
            let active_ext = if caret_i.is_defined(&self.heap) {
                Some(caret_i.to_perl_string(&self.heap, &self.interner).into_owned())
            } else {
                self.inplace_ext.clone()
            };
            if let Some(ext) = active_ext {
                if self.open_argv_inplace(&path, &ext) {
                    if carry_lineno > 0 {
                        if let Some(in_id) = self.get_std_io(SymId::ARGV) {
                            if let Some(HeapObj::Io(io)) = self.heap.get_mut(in_id) {
                                io.lineno = carry_lineno;
                            }
                        }
                    }
                    continue;
                }
            }

            match std::fs::File::open(&path) {
                Ok(f) => {
                    let mut io = IoObj::from_file(f, path, "<".to_owned());
                    io.lineno = carry_lineno;
                    let io_id = self.heap.alloc(HeapObj::Io(Box::new(io)));
                    self.set_glob_io(SymId::MAIN, SymId::ARGV, io_id);
                    self.sync_argv_io_cache(Some(io_id));
                    self.heap.release_id(io_id);
                }
                Err(e) => {
                    let chunk = if carry_lineno > 0 {
                        format!(", <> line {}", carry_lineno)
                    } else {
                        String::new()
                    };
                    let msg = format!(
                        "Can't open {}: {} at {} line {}{}.\n",
                        path,
                        e,
                        self.current_file(),
                        self.current_line(),
                        chunk
                    );
                    let _ = self.emit_runtime_warning(msg);
                    just_closed_eof = true;
                }
            }
        }
    }

    #[inline(never)]
    fn exec_split_space_builtin_op(&mut self, dst: Reg, base: usize) -> bool {
        let pat_v = self.list_buf[0];
        let is_space = pat_v
            .as_small_str()
            .map(|(b, l)| l == 1 && b[0] == b' ')
            .unwrap_or(false);
        if !is_space {
            return false;
        }
        let str_v = self.list_buf[1];
        let mut sbuf = [0u8; 512];
        let slen: Option<usize> = str_v.as_heap().and_then(|sid| {
            if let Some(HeapObj::Str(s)) = self.heap.get(sid) {
                if s.len() <= 512 && s.is_ascii() {
                    sbuf[..s.len()].copy_from_slice(s.as_bytes());
                    return Some(s.len());
                }
            }
            None
        });
        let Some(sl) = slen else {
            return false;
        };
        self.list_buf.clear();
        let bytes = &sbuf[..sl];
        let mut i = 0usize;
        let mut count = 0i64;
        while i < sl {
            while i < sl && is_perl_ws(bytes[i]) {
                i += 1;
            }
            if i >= sl {
                break;
            }
            let start = i;
            while i < sl && !is_perl_ws(bytes[i]) {
                i += 1;
            }
            let tok = unsafe { std::str::from_utf8_unchecked(&bytes[start..i]) };
            let sv = self.heap.alloc_str_val(tok);
            self.list_buf.push(sv);
            count += 1;
        }
        if pat_v.is_heap() { self.heap.release(pat_v); }
        if str_v.is_heap() { self.heap.release(str_v); }
        self.list_written = true;
        self.set_reg_owned(base, dst, Value::from_i48_unchecked(count));
        true
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn emit_nul_pathname_warning(&mut self, kind: &str, raw: &str) -> VmResult<()> {
        let fidx = match self.frames.len().checked_sub(1) {
            Some(i) => i,
            None => return Ok(()),
        };
        let warn_on = (self.frame_at(fidx).warnings_mask & warn_flags::IO) != 0
            || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        if !warn_on {
            return Ok(());
        }
        let escaped = escape_nul_for_msg(raw);
        let msg = self.err_at(&format!("Invalid \\0 character in {kind}: {escaped}"));
        self.emit_runtime_warning(msg)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn warn_inc_nul_entries(&mut self) -> VmResult<()> {
        let Some(inc_id) = self.get_global_array_opt(SymId::MAIN, SymId::INC) else {
            return Ok(());
        };
        if self.tied_arrays.get_live(inc_id, &self.heap).is_some() {
            return Ok(());
        }
        let nul_dirs: Vec<String> = match self.heap.get(inc_id) {
            Some(HeapObj::Array(arr)) => arr
                .iter()
                .filter_map(|&v| {
                    if !v.is_defined(&self.heap) || v.as_ref_target(&self.heap).is_some() {
                        return None;
                    }
                    let s = v.to_perl_string(&self.heap, &self.interner);
                    if s.contains('\0') {
                        Some(s.into_owned())
                    } else {
                        None
                    }
                })
                .collect(),
            _ => Vec::new(),
        };
        for d in nul_dirs {
            self.emit_nul_pathname_warning("@INC entry for require", &d)?;
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn pos_key_from_raw_arg(&self, rv: Value) -> Option<PosKey> {
        let rid = rv.as_heap()?;
        match self.heap.get(rid) {
            Some(HeapObj::LvalueElem { container, key, is_hash }) => {
                let (container, key, is_hash) = (*container, *key, *is_hash);
                if is_hash {
                    let ks = key.to_perl_string(&self.heap, &self.interner);
                    let h = Self::pos_hash_key(&ks);
                    Some(PosKey::Elem(container, self.heap.slot_gen(container), h))
                } else if matches!(self.heap.get(container), Some(HeapObj::ScalarCell(_))) {
                    Some(PosKey::Cell(container, self.heap.slot_gen(container)))
                } else {
                    let mut idx = key.to_i64(&self.heap);
                    if idx < 0 {
                        if let Some(HeapObj::Array(a)) = self.heap.get(container) {
                            idx += a.len() as i64;
                        }
                    }
                    if idx >= 0 {
                        Some(PosKey::Elem(container, self.heap.slot_gen(container), idx as u64))
                    } else {
                        None
                    }
                }
            }
            Some(HeapObj::ScalarCell(_)) => Some(PosKey::Cell(rid, self.heap.slot_gen(rid))),
            _ => None,
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn compile_partial_eval_subs(
        &mut self,
        code: &str,
        pkg: SymId,
        eval_name: &str,
        warn_on: bool,
        caller_wmask: u32,
    ) {
        let partial_stmts = match Parser::parse_source_partial(code) {
            Ok(_) => return,
            Err((_, stmts)) => stmts,
        };
        let sub_stmts: Vec<crate::ast::Stmt> = partial_stmts
            .into_iter()
            .filter(|s| matches!(&s.kind, crate::ast::StmtKind::SubDef { .. }))
            .collect();
        if sub_stmts.is_empty() {
            return;
        }
        let sprog = crate::ast::Program {
            stmts: sub_stmts,
            data_section: None,
            typed_my_classes: Vec::new(),
            typed_field_checks: Vec::new(),
            lex_warnings: Vec::new(),
            has_format: false,
            has_tie_or_overload: false,
            needs_phase_lexical_scan: false,
        };
        let mut compiler = Compiler::new(&mut self.interner, eval_name);
        compiler.set_initial_pragmas(
            self.initial_current_sub,
            self.initial_bitwise,
            self.initial_mro_c3,
        );
        compiler.set_initial_warnings(warn_on, caller_wmask);
        if let Ok(compiled) = compiler.compile_eval_program_with_env_ctx(&sprog, pkg, &[], Context::Void) {
            let _ = self.install_compiled_program(compiled, pkg, eval_name, None, false, false);
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn format_require_cant_locate_error(&self, spec: &str, eno: i32) -> String {
        if eno != 2 && eno != 21 {
            let os_msg = std::io::Error::from_raw_os_error(eno).to_string();
            let clean = os_msg.split(" (os error").next().unwrap_or(&os_msg);
            return format!(
                "Can't locate {}: {} at {} line {}.\n",
                spec,
                clean,
                self.current_file(),
                self.current_line()
            );
        }
        if !spec.ends_with(".h") && !spec.ends_with(".ph") {
            return stdlib::format_cant_locate_error(self, spec);
        }
        let mut inc_list = String::new();
        if let Some(inc_id) = self.get_global_array_opt(SymId::MAIN, SymId::INC) {
            if let Some(HeapObj::Array(arr)) = self.heap.get(inc_id) {
                for (idx, v) in arr.iter().enumerate() {
                    if idx > 0 {
                        inc_list.push(' ');
                    }
                    inc_list.push_str(&v.to_perl_string(&self.heap, &self.interner));
                }
            }
        }
        let hint = if spec.ends_with(".h") {
            " (change .h to .ph maybe?) (did you run h2ph?)"
        } else {
            " (did you run h2ph?)"
        };
        format!(
            "Can't locate {} in @INC{} (@INC contains: {}) at {} line {}.\n",
            spec,
            hint,
            inc_list,
            self.current_file(),
            self.current_line()
        )
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    pub fn decode_require_source_bytes(&mut self, bytes: &[u8]) -> String {
        if !bytes.is_ascii()
            && !bytes.starts_with(&[0xEF, 0xBB, 0xBF])
            && !source_bytes_has_use_utf8(bytes)
        {
            let open_sym = self.interner.intern("^OPEN");
            let open_val = self.get_global_scalar(SymId::MAIN, open_sym);
            let open_str = open_val.to_perl_string(&self.heap, &self.interner);
            if open_str.contains(":utf8") {
                return bytes.iter().map(|&b| b as char).collect();
            }
        }
        decode_perl_source_bytes(bytes)
    }

    #[cold]
    #[inline(never)]
    fn value_to_range_i64(&self, v: Value, is_foreach: bool) -> Result<i64, String> {
        if let Some(i) = v.as_inline_int() {
            return Ok(i);
        }
        if v.is_undef() || v.is_false_singleton() {
            return Ok(0);
        }
        if let Some(id) = v.as_heap() {
            match self.heap.get(id) {
                Some(HeapObj::BigInt(bi)) => {
                    let iv = i64::try_from(*bi).map_err(|_| {
                        self.err_at("Range iterator outside integer range")
                    })?;
                    if is_foreach && (iv as f64) <= (i64::MIN as f64) {
                        return Err(self.err_at("Range iterator outside integer range"));
                    }
                    return Ok(iv);
                }
                Some(HeapObj::Str(s)) => {
                    let t = s.trim();
                    if let Ok(bi) = t.parse::<i128>() {
                        let iv = i64::try_from(bi).map_err(|_| {
                            self.err_at("Range iterator outside integer range")
                        })?;
                        if is_foreach && (iv as f64) <= (i64::MIN as f64) {
                            return Err(self.err_at("Range iterator outside integer range"));
                        }
                        return Ok(iv);
                    }
                }
                _ => {}
            }
        }
        let f = v.to_f64(&self.heap);
        if !f.is_finite()
            || f >= 9223372036854775808.0
            || if is_foreach { f <= -9223372036854775808.0 } else { f < -9223372036854775808.0 }
        {
            return Err(self.err_at("Range iterator outside integer range"));
        }
        Ok(f.trunc() as i64)
    }

    #[cold]
    #[inline(never)]
    fn exec_build_range_list_op(&mut self, fid: usize, ip: usize, base: usize, lhs: Reg, rhs: Reg) -> VmResult<()> {
        let is_foreach = matches!(
            self.subs[fid].ops.get(ip),
            Some(Op::NewArrayFromList { .. })
        );
        let a = self.reg_at(base + lhs as usize);
        let b = self.reg_at(base + rhs as usize);
        if (a.is_float() && !a.to_f64(&self.heap).is_finite())
            || (b.is_float() && !b.to_f64(&self.heap).is_finite())
        {
            return Err(self.err_at("Range iterator outside integer range"));
        }
        if a.is_undef() && b.is_undef() {
            let sv = self.heap.alloc_str_val("");
            self.list_buf.push(sv);
            return Ok(());
        }
        let is_num_val = |v: Value| -> bool {
            v.as_inline_int().is_some()
                || v.is_float()
                || v.as_heap().is_some_and(|id| matches!(self.heap.get(id), Some(HeapObj::BigInt(_))))
        };
        let str_is_num = |v: Value| -> bool {
            if v.is_undef() {
                return false;
            }
            if is_num_val(v) {
                return true;
            }
            let s = v.to_perl_string(&self.heap, &self.interner);
            let t = s.trim();
            if t.is_empty() {
                return false;
            }
            if t.len() > 1 && t.starts_with('0') && t.bytes().all(|c| c.is_ascii_digit()) {
                return false;
            }
            v.looks_like_number(&self.heap)
        };
        let a_num = str_is_num(a);
        let b_num = str_is_num(b);
        let use_numeric = (a_num && b_num) || (a.is_undef() && b_num) || (a_num && b.is_undef());
        if use_numeric {
            let ia = self.value_to_range_i64(a, is_foreach)?;
            let ib = self.value_to_range_i64(b, is_foreach)?;
            if ia <= ib {
                let count = (ib as i128) - (ia as i128) + 1;
                if count > 100_000_000 {
                    return Err("Out of memory!\n".to_owned());
                }
                for n in ia..=ib {
                    self.list_buf.push(Value::from_i64(n, &mut self.heap));
                }
            }
            return Ok(());
        }
        let sa = if a.is_undef() {
            String::new()
        } else {
            a.to_perl_string(&self.heap, &self.interner).into_owned()
        };
        let sb = if b.is_undef() {
            String::new()
        } else {
            b.to_perl_string(&self.heap, &self.interner).into_owned()
        };
        let sa_chars = sa.chars().count();
        let sb_chars = sb.chars().count();
        if sa_chars > sb_chars {
            return Ok(());
        }
        if sa.is_empty() {
            let sv = self.heap.alloc_str_val("");
            self.list_buf.push(sv);
            return Ok(());
        }
        if !sa.bytes().all(|c| c.is_ascii_alphanumeric()) {
            let sv = self.heap.alloc_str(sa);
            self.list_buf.push(sv);
            return Ok(());
        }
        let mut cur = sa;
        let mut guard = 0usize;
        while cur.chars().count() <= sb_chars && guard < 100_000 {
            let sv = self.heap.alloc_str(cur.clone());
            self.list_buf.push(sv);
            if cur == sb {
                break;
            }
            match perl_str_inc(&cur) {
                Some(next) if next.chars().count() <= sb_chars => cur = next,
                _ => break,
            }
            guard += 1;
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_repeat_list_op(&mut self, base: usize, dst: Reg, count_reg: Reg, ctx: Context) -> VmResult<()> {
        let items = std::mem::take(&mut self.list_buf);
        let cnt_v = self.reg_at(base + count_reg as usize);
        let rf = cnt_v.to_f64(&self.heap);
        let n = if !rf.is_finite() {
            0usize
        } else if rf > 16_777_216.0 {
            for it in items {
                self.heap.release(it);
            }
            return Err("Out of memory during list repeat".to_owned());
        } else {
            let raw_n = cnt_v.to_i64(&self.heap);
            if raw_n < 0 {
                let fidx = self.frames.len() - 1;
                let warn_on = (self.frame_at(fidx).warnings_mask & warn_flags::MISC) != 0
                    || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
                if warn_on {
                    let msg = self.err_at("Negative repeat count does nothing");
                    self.emit_runtime_warning(msg)?;
                }
            }
            raw_n.max(0) as usize
        };
        if items.len().saturating_mul(n) > 16 * 1024 * 1024 {
            for it in items {
                self.heap.release(it);
            }
            return Err("Out of memory during list repeat".to_owned());
        }
        if ctx == Context::List {
            if n > 0 && !items.is_empty() {
                self.list_buf.reserve(items.len() * n);
                if dst == Reg::MAX && n > 1 {
                    let mut wrapped = Vec::with_capacity(items.len());
                    for &it in &items {
                        let already_cell = it.as_heap().is_some_and(|id| {
                            matches!(
                                self.heap.get(id),
                                Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
                            )
                        });
                        if already_cell {
                            self.heap.retain(it);
                            wrapped.push(it);
                        } else {
                            let cid = self.heap.alloc_cell(it);
                            let eid = self.heap.alloc(HeapObj::LvalueElem {
                                container: cid,
                                key: Value::UNDEF,
                                is_hash: false,
                            });
                            wrapped.push(Value::from_heap(eid));
                        }
                    }
                    for _ in 0..n {
                        for &w in &wrapped {
                            self.heap.retain(w);
                            self.list_buf.push(w);
                        }
                    }
                    for w in wrapped {
                        self.heap.release(w);
                    }
                } else {
                    for _ in 0..n {
                        for &it in &items {
                            self.heap.retain(it);
                            self.list_buf.push(it);
                        }
                    }
                }
            }
            let len = self.list_buf.len() as i64;
            for it in items {
                self.heap.release(it);
            }
            if dst != Reg::MAX {
                self.set_reg_owned(base, dst, Value::from_i48_unchecked(len));
            }
        } else {
            let last = items.last().copied().unwrap_or(Value::UNDEF);
            let sa = last.to_perl_string(&self.heap, &self.interner).into_owned();
            for it in items {
                self.heap.release(it);
            }
            let nv = self.heap.alloc_str(sa.repeat(n));
            self.set_reg_owned(base, dst, nv);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_glob_op(&mut self, fid: usize, base: usize, dst: Reg, pat_str: u32, ctx: Context) -> VmResult<()> {
        let pat = self.sub_at(fid).const_strs[pat_str as usize].clone();
        let pv = self.heap.alloc_str(pat);
        let res = builtins::call_builtin(self, BuiltinId::Glob, vec![pv], None, ctx)?;
        self.heap.release(pv);
        self.set_reg_owned(base, dst, res);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_file_test_op(&mut self, base: usize, dst: Reg, flag: char, operand: Reg) {
        let op_v = self.reg_at(base + operand as usize);
        if !self.tied_scalars.is_empty() {
            if let Some(cid) = op_v.as_ref_target(&self.heap) {
                if self.tied_scalars.contains_live(cid, &self.heap) {
                    if let Ok(fetched) = self.read_cell_maybe_tied(cid) {
                        let eff = if fetched
                            .as_heap()
                            .is_some_and(|fid_h| matches!(self.heap.get(fid_h), Some(HeapObj::Glob(_))))
                        {
                            fetched
                        } else {
                            op_v
                        };
                        let r = builtins::eval_file_test(self, flag, eff);
                        self.heap.release(fetched);
                        self.set_reg_owned(base, dst, r);
                        return;
                    }
                }
            }
        }
        let r = builtins::eval_file_test(self, flag, op_v);
        self.set_reg_owned(base, dst, r);
    }

    #[cold]
    #[inline(never)]
    fn exec_push_try_op(&mut self, fidx: usize, fid: usize, ip: usize, catch_target: u32, dst: Reg) {
        let empty = Value::from_small_str("").unwrap();
        self.heap.cell_set(self.eval_err_cell, empty);
        if let Some(obj) = self.pending_die_obj.take() {
            self.heap.release(obj);
        }
        let push_ip = ip.saturating_sub(1);
        let catch_ip = catch_target as usize;
        let eval_ctx = self.eval_block_ctx(fidx, catch_ip, dst);
        let line = self.subs[fid].lines.get(push_ip).copied().unwrap_or(0);
        self.try_stack.push(TryFrame {
            frame_depth: self.frames.len(),
            push_ip,
            catch_ip,
            dst_reg: dst,
            local_undo_mark: self.local_undo.len(),
            local_marks_len: self.local_marks.len(),
            eval_ctx,
            line,
        });
    }

    #[cold]
    #[inline(never)]
    fn exec_apply_case_modes_op(&mut self, base: usize, dst: Reg) {
        let buf = std::mem::take(&mut self.case_buf);
        let out = apply_case_modes(buf);
        let sv = self.heap.alloc_str(out);
        self.set_reg_owned(base, dst, sv);
    }

    #[cold]
    #[inline(never)]
    fn exec_hash_get_const_op(&mut self, fid: usize, base: usize, dst: Reg, target: Reg, key_idx: u32) -> VmResult<()> {
        let mut tv = self.reg_at(base + target as usize);
        if tv.is_undef() {
            let rv = self.heap.alloc_hash_ref(PerlHash::new());
            self.set_reg_owned(base, target, rv);
            tv = rv;
        }
        if let Some(id) = tv.as_heap() {
            if matches!(self.heap.get(id), Some(HeapObj::Glob(_))) {
                let k = self.sub_at(fid).const_strs[key_idx as usize].clone();
                let rv = self.read_glob_slot(id, &k);
                self.set_reg_owned(base, dst, rv);
                return Ok(());
            }
        }
        let ov_opt = self.resolve_overload_container(tv, true)?;
        let tgt = ov_opt.unwrap_or(tv);
        let raw_tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let tid = self.resolve_sym_hash_target(tgt, raw_tid)?;
        if let Some(id) = tid {
            if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                let kv = self.subs[fid].const_str_vals[key_idx as usize];
                let out = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[kv], Context::Scalar) {
                    Some(res) => res?,
                    None => Value::UNDEF,
                };
                if let Some(ov) = ov_opt { self.heap.release(ov); }
                self.set_reg_owned(base, dst, out);
                return Ok(());
            }
            if id == self.os_err_hash_id {
                let ks = &self.subs[fid].const_strs[key_idx as usize];
                let v = self.read_errno_hash_entry(ks);
                self.set_reg_owned(base, dst, v);
                if let Some(ov) = ov_opt { self.heap.release(ov); }
                return Ok(());
            }
            if let Some(pkg) = self.stash_hash_pkg(id) {
                self.sync_stash_hash(pkg, id);
            }
            let is_main_stash = !self.const_subs.is_empty()
                && self.get_global_hash_opt(SymId::MAIN, SymId::EMPTY) == Some(id);
            let kv = self.subs[fid].const_str_vals[key_idx as usize];
            let found = if kv.is_small_str() {
                match self.heap.get(id) {
                    Some(HeapObj::Hash(m)) => m.get_by_val(kv, ""),
                    _ => None,
                }
            } else {
                let ks = &self.subs[fid].const_strs[key_idx as usize];
                match self.heap.get(id) {
                    Some(HeapObj::Hash(m)) => m.get_str(ks),
                    _ => None,
                }
            };
            if let Some(v) = found {
                self.set_reg(base, dst, v);
                if let Some(ov) = ov_opt { self.heap.release(ov); }
                return Ok(());
            }
            if is_main_stash {
                let ks = self.sub_at(fid).const_strs[key_idx as usize].clone();
                let sym = self.interner.intern(&ks);
                if self.const_subs.contains(&(SymId::MAIN, sym)) {
                    let cid = self.heap.alloc_cell(Value::ZERO);
                    let rv = self.heap.alloc_ref(cid);
                    self.heap.release_id(cid);
                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                    self.set_reg_owned(base, dst, rv);
                    return Ok(());
                }
            }
        }
        if let Some(ov) = ov_opt { self.heap.release(ov); }
        self.set_reg_owned(base, dst, Value::UNDEF);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_array_set_imm_op(&mut self, base: usize, target: Reg, idx: u16, val: Reg) -> VmResult<()> {
        let mut tv = self.reg_at(base + target as usize);
        let vv = self.reg_at(base + val as usize);
        if tv.is_undef() {
            let v = self.heap.take_scratch_vec();
            let rv = self.heap.alloc_array_ref(v);
            self.set_reg_owned(base, target, rv);
            tv = rv;
        }
        let ov_opt = self.resolve_overload_container(tv, false)?;
        let tgt = ov_opt.unwrap_or(tv);
        let raw_tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let tid = self.resolve_sym_array_target(tgt, raw_tid)?;
        if let Some(id) = tid {
            if self.is_named_capture_hash(id) {
                if let Some(ov) = ov_opt {
                    self.heap.release(ov);
                }
                return Err(self.err_at("Modification of a read-only value attempted"));
            }
            if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                self.heap.cell_set(id, vv);
            } else if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                let iv = Value::from_i48_unchecked(idx as i64);
                if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[iv, vv], Context::Void) {
                    let r = res?;
                    self.heap.release(r);
                }
            } else {
                if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&id) {
                    self.isa_epoch += 1;
                }
                let lv_id_opt = if let Some(HeapObj::Array(arr)) = self.heap.get(id) {
                    arr.get(idx as usize).and_then(|v| v.as_heap()).filter(|&eid| {
                        matches!(self.heap.get(eid), Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }))
                    })
                } else {
                    None
                };
                if let Some(lv_id) = lv_id_opt {
                    self.write_lvalue_target(Value::from_heap(lv_id), vv)?;
                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                    return Ok(());
                }
                self.heap.retain(vv);
                let mut gap_range: Option<(usize, usize)> = None;
                let old = if let Some(HeapObj::Array(arr)) = self.heap.get_mut(id) {
                    let u = idx as usize;
                    if u >= arr.len() {
                        let old_len = arr.len();
                        arr.resize(u + 1, Value::UNDEF);
                        if u > old_len {
                            gap_range = Some((old_len, u));
                        }
                    }
                    let prev = arr[u];
                    arr[u] = vv;
                    Some(prev)
                } else {
                    self.heap.release(vv);
                    None
                };
                if let Some((old_len, u)) = gap_range {
                    let slots = self.deleted_array_slots.entry(id).or_default();
                    for s in old_len..u {
                        slots.insert(s);
                    }
                }
                if !self.pos_map.is_empty() {
                    self.invalidate_pos_elem(id, idx as u64);
                }
                if !self.deleted_array_slots.is_empty() {
                    if let Some(slots) = self.deleted_array_slots.get_mut(&id) {
                        slots.remove(&(idx as usize));
                        if slots.is_empty() {
                            self.deleted_array_slots.remove(&id);
                        }
                    }
                }
                if let Some(ov) = old {
                    if let Some(oid) = ov.as_heap() {
                        if let Some(HeapObj::Glob(g)) = self.heap.get(oid) {
                            if g.io.is_some()
                                && g.io == self.last_read_io
                                && !matches!(vv.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Glob(_)))
                            {
                                self.last_read_io = None;
                            }
                        }
                    }
                    self.heap.release(ov);
                }
            }
        }
        if let Some(ov) = ov_opt { self.heap.release(ov); }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_hash_set_const_op(&mut self, base: usize, target: Reg, key_idx: u32, val: Reg) -> VmResult<()> {
        let fid = self.frame_at(self.frames.len() - 1).func_id as usize;
        let kv = self.subs[fid].const_str_vals[key_idx as usize];
        let mut tv = self.reg_at(base + target as usize);
        let vv = self.reg_at(base + val as usize);
        if tv.is_undef() {
            let rv = self.heap.alloc_hash_ref(PerlHash::new());
            self.set_reg_owned(base, target, rv);
            tv = rv;
        }
        let ov_opt = self.resolve_overload_container(tv, true)?;
        let tgt = ov_opt.unwrap_or(tv);
        let raw_tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let tid = self.resolve_sym_hash_target(tgt, raw_tid)?;
        if let Some(id) = tid {
            if self.is_named_capture_hash(id) {
                if let Some(ov) = ov_opt {
                    self.heap.release(ov);
                }
                return Err(self.err_at("Modification of a read-only value attempted"));
            }
            if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                self.heap.cell_set(id, vv);
            } else if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[kv, vv], Context::Void) {
                    let r = res?;
                    self.heap.release(r);
                }
            } else if let Some(stash_pkg) = self.stash_hash_pkg(id) {
                let k_owned = self.sub_at(fid).const_strs[key_idx as usize].clone();
                self.write_stash_hash_entry(stash_pkg, &k_owned, vv);
            } else {
                if !self.readonly_hash_keys.is_empty() {
                    let ks = self.sub_at(fid).const_strs[key_idx as usize].clone();
                    if self.readonly_hash_keys.contains(&(id, self.heap.gen_of(id), ks)) {
                        if let Some(ov) = ov_opt {
                            self.heap.release(ov);
                        }
                        return Err(self.err_at("Modification of a read-only value attempted"));
                    }
                }
                if id == self.sig_hash_id {
                    let ks = self.sub_at(fid).const_strs[key_idx as usize].clone();
                    self.sync_sig_entry(&ks, vv)?;
                }
                if !self.pos_map.is_empty() {
                    let hk = Self::pos_hash_key(self.sub_at(fid).const_strs[key_idx as usize].as_str());
                    self.invalidate_pos_elem(id, hk);
                }
                self.heap.retain(vv);
                let old = if kv.is_small_str() {
                    if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                        m.insert_small_key(kv, vv)
                    } else {
                        self.heap.release(vv);
                        None
                    }
                } else {
                    let k_owned = self.sub_at(fid).const_strs[key_idx as usize].clone();
                    if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                        m.insert(k_owned, vv)
                    } else {
                        self.heap.release(vv);
                        None
                    }
                };
                if let Some(ov) = old {
                    if let Some(oid) = ov.as_heap() {
                        if let Some(HeapObj::Glob(g)) = self.heap.get(oid) {
                            if g.io.is_some()
                                && g.io == self.last_read_io
                                && !matches!(vv.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Glob(_)))
                            {
                                self.last_read_io = None;
                            }
                        }
                    }
                    self.heap.release(ov);
                }
            }
        }
        if let Some(ov) = ov_opt { self.heap.release(ov); }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn exec_hash_inc_op(
        &mut self,
        base: usize,
        target: Reg,
        key: Reg,
        delta: i8,
        dst: Reg,
        is_post: bool,
        want_val: bool,
        magic_str: bool,
    ) -> VmResult<()> {
        let mut tv = self.reg_at(base + target as usize);
        if tv.is_undef() {
            let rv = self.heap.alloc_hash_ref(PerlHash::new());
            self.set_reg_owned(base, target, rv);
            tv = rv;
        }
        let kv = self.reg_at(base + key as usize);
        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
        let Some(id) = tid else {
            if want_val {
                self.set_reg_owned(base, dst, Value::from_i48_unchecked(delta as i64));
            }
            return Ok(());
        };
        if !self.readonly_hash_keys.is_empty() {
            let ks = kv.to_perl_string(&self.heap, &self.interner).into_owned();
            if self.readonly_hash_keys.contains(&(id, self.heap.gen_of(id), ks)) {
                return Err(self.err_at("Modification of a read-only value attempted"));
            }
        }
        let fast_old = if kv.is_small_str() {
            match self.heap.get_mut(id) {
                Some(HeapObj::Hash(m)) => m.try_inc_int(kv, None, delta as i64),
                _ => Value::UNDEF,
            }
        } else {
            let mut stack_buf = [0u8; 64];
            let mut stack_len: Option<usize> = None;
            if let Some(kid) = kv.as_heap() {
                if let Some(HeapObj::Str(s)) = self.heap.get(kid) {
                    if s.len() <= 64 {
                        stack_buf[..s.len()].copy_from_slice(s.as_bytes());
                        stack_len = Some(s.len());
                    }
                }
            }
            if let Some(sl) = stack_len {
                let k_str = unsafe { std::str::from_utf8_unchecked(&stack_buf[..sl]) };
                match self.heap.get_mut(id) {
                    Some(HeapObj::Hash(m)) => m.try_inc_int(kv, Some(k_str), delta as i64),
                    _ => Value::UNDEF,
                }
            } else {
                let k_owned = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                match self.heap.get_mut(id) {
                    Some(HeapObj::Hash(m)) => m.try_inc_int(kv, Some(&k_owned), delta as i64),
                    _ => Value::UNDEF,
                }
            }
        };
        if !fast_old.is_undef() {
            if want_val {
                let rv = if is_post {
                    fast_old
                } else {
                    Value::from_i48_unchecked(fast_old.as_inline_int().unwrap() + delta as i64)
                };
                self.set_reg(base, dst, rv);
            }
            return Ok(());
        }
        let k_owned = kv.to_perl_string(&self.heap, &self.interner).into_owned();
        let old_v = match self.heap.get(id) {
            Some(HeapObj::Hash(m)) => m.get_str(&k_owned).unwrap_or(Value::UNDEF),
            _ => Value::UNDEF,
        };
        let new_v = if magic_str && delta > 0 {
            let is_str = old_v.is_small_str()
                || matches!(old_v.as_heap().and_then(|hid| self.heap.get(hid)), Some(HeapObj::Str(_)));
            if is_str {
                let s = old_v.to_perl_string(&self.heap, &self.interner);
                if let Some(ms) = crate::value::perl_str_inc(&s) {
                    self.heap.alloc_str(ms)
                } else {
                    self.num_to_value(old_v.to_f64(&self.heap) + delta as f64)
                }
            } else {
                self.num_to_value(old_v.to_f64(&self.heap) + delta as f64)
            }
        } else {
            self.num_to_value(old_v.to_f64(&self.heap) + delta as f64)
        };
        self.heap.retain(new_v);
        let prev = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
            m.insert(k_owned, new_v)
        } else {
            self.heap.release(new_v);
            None
        };
        if want_val {
            self.set_reg(base, dst, if is_post { old_v } else { new_v });
        }
        self.heap.release(new_v);
        if let Some(ov) = prev {
            self.heap.release(ov);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_index_exists_op(&mut self, base: usize, dst: Reg, target: Reg, key: Reg, is_hash: bool) -> VmResult<()> {
        let tv = self.reg_at(base + target as usize);
        let kv = self.reg_at(base + key as usize);
        let ov_opt = self.resolve_overload_container(tv, is_hash)?;
        let tgt = ov_opt.unwrap_or(tv);
        let raw_tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let tid = if !kv.is_undef() {
            if is_hash {
                self.resolve_sym_hash_target(tgt, raw_tid)?
            } else {
                self.resolve_sym_array_target(tgt, raw_tid)?
            }
        } else {
            raw_tid
        };
        let exists = if let Some(id) = tid {
            if is_hash {
                if let Some(tie_obj) = self.tied_hashes.get_live(id, &self.heap) {
                    let rv = match self.call_tied_container_method(tie_obj, SymId::EXISTS_METHOD, &[kv], Context::Scalar) {
                        Some(res) => res?,
                        None => Value::FALSE,
                    };
                    let b = rv.is_truthy(&self.heap);
                    self.heap.release(rv);
                    b
                } else {
                    if let Some(pkg) = self.stash_hash_pkg(id) {
                        self.sync_stash_hash(pkg, id);
                    }
                    if kv.is_small_str() {
                        matches!(self.heap.get(id), Some(HeapObj::Hash(m)) if m.get_by_val(kv, "").is_some())
                    } else {
                        let k = kv.to_perl_string(&self.heap, &self.interner);
                        matches!(self.heap.get(id), Some(HeapObj::Hash(m)) if m.contains_key(&k))
                    }
                }
            } else if let Some(tie_obj) = self.tied_arrays.get_live(id, &self.heap) {
                let rv = match self.call_tied_container_method(tie_obj, SymId::EXISTS_METHOD, &[kv], Context::Scalar) {
                    Some(res) => res?,
                    None => Value::FALSE,
                };
                let b = rv.is_truthy(&self.heap);
                self.heap.release(rv);
                b
            } else {
                let idx = kv.to_i64(&self.heap);
                if idx >= 0 {
                    let u = idx as usize;
                    let in_bounds = matches!(self.heap.get(id), Some(HeapObj::Array(a)) if u < a.len());
                    if in_bounds {
                        !self.deleted_array_slots.get(&id).is_some_and(|s| s.contains(&u))
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
        } else {
            false
        };
        if let Some(ov) = ov_opt { self.heap.release(ov); }
        let res = if exists { Value::ONE } else { self.heap.alloc_str(String::new()) };
        self.set_reg_owned(base, dst, res);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn exec_hash_inc_concat2_op(
        &mut self,
        base: usize,
        target: Reg,
        a: Reg,
        sep_idx: u16,
        b: Reg,
        delta: i8,
        dst: Reg,
        is_post: bool,
        want_val: bool,
        magic_str: bool,
    ) {
        let mut tv = self.reg_at(base + target as usize);
        if tv.is_undef() {
            let rv = self.heap.alloc_hash_ref(PerlHash::new());
            self.set_reg_owned(base, target, rv);
            tv = rv;
        }
        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
        let Some(id) = tid else {
            if want_val {
                self.set_reg_owned(base, dst, Value::from_i48_unchecked(delta as i64));
            }
            return;
        };
        let fid = self.frame_at(self.frames.len() - 1).func_id as usize;
        let sa = self.reg_at(base + a as usize).to_perl_string(&self.heap, &self.interner);
        let sb = self.reg_at(base + b as usize).to_perl_string(&self.heap, &self.interner);
        let sep = if sep_idx == u16::MAX {
            ""
        } else {
            self.sub_at(fid).const_strs[sep_idx as usize].as_str()
        };
        let mut k_owned = String::with_capacity(sa.len() + sep.len() + sb.len());
        k_owned.push_str(&sa);
        k_owned.push_str(sep);
        k_owned.push_str(&sb);
        let old_v = match self.heap.get(id) {
            Some(HeapObj::Hash(m)) => m.get_str(&k_owned).unwrap_or(Value::UNDEF),
            _ => Value::UNDEF,
        };
        let new_v = if magic_str && delta > 0 {
            let is_str = old_v.is_small_str()
                || matches!(old_v.as_heap().and_then(|hid| self.heap.get(hid)), Some(HeapObj::Str(_)));
            if is_str {
                let s = old_v.to_perl_string(&self.heap, &self.interner);
                if let Some(ms) = crate::value::perl_str_inc(&s) {
                    self.heap.alloc_str(ms)
                } else {
                    self.num_to_value(old_v.to_f64(&self.heap) + delta as f64)
                }
            } else {
                self.num_to_value(old_v.to_f64(&self.heap) + delta as f64)
            }
        } else {
            self.num_to_value(old_v.to_f64(&self.heap) + delta as f64)
        };
        self.heap.retain(new_v);
        let prev = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
            m.insert(k_owned, new_v)
        } else {
            self.heap.release(new_v);
            None
        };
        if want_val {
            self.set_reg(base, dst, if is_post { old_v } else { new_v });
        }
        self.heap.release(new_v);
        if let Some(ov) = prev {
            self.heap.release(ov);
        }
    }
}

fn expand_subst_repl(repl: &str, text: &str, m: &crate::regex_engine::MatchResult) -> String {
    if !repl.contains('$') {
        return repl.to_owned();
    }
    let bytes = repl.as_bytes();
    let mut out = String::with_capacity(repl.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'&' {
                out.push_str(&text[m.full_span.0..m.full_span.1]);
                i += 2;
                continue;
            }
            if bytes[i + 1].is_ascii_digit() {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                let idx: usize = repl[i + 1..j].parse().unwrap_or(0);
                if idx >= 1 {
                    if let Some(Some((s, e))) = m.captures.get(idx - 1) {
                        out.push_str(&text[*s..*e]);
                    }
                }
                i = j;
                continue;
            }
        }
        let ch = repl[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn merge_regex_flags(base: RegexFlags, extra: RegexFlags) -> RegexFlags {
    RegexFlags {
        case_insensitive: base.case_insensitive || extra.case_insensitive,
        multiline: base.multiline || extra.multiline,
        singleline: base.singleline || extra.singleline,
        extended: base.extended || extra.extended,
        global: base.global || extra.global,
        keep_pos: base.keep_pos || extra.keep_pos,
        compile_once: base.compile_once || extra.compile_once,
        non_destructive: base.non_destructive || extra.non_destructive,
        eval_replace: base.eval_replace || extra.eval_replace,
        translit_comp: base.translit_comp || extra.translit_comp,
        translit_del: base.translit_del || extra.translit_del,
        translit_squash: base.translit_squash || extra.translit_squash,
        extended_xx: base.extended_xx || extra.extended_xx,
        ascii_aa: base.ascii_aa || extra.ascii_aa,
        no_capture: base.no_capture || extra.no_capture,
        preserve_match: base.preserve_match || extra.preserve_match,
        match_once: base.match_once || extra.match_once,
    }
}

fn undef_sub_stub(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Err(vm.err_at_cur("Undefined subroutine called"))
}

#[cold]
#[inline(never)]
fn normalize_pkg_name(name: &str) -> &str {
    if name.is_empty() {
        return "";
    }
    let mut s = name;
    loop {
        if let Some(rest) = s.strip_prefix("main::") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix("::") {
            s = rest;
        } else {
            break;
        }
    }
    while let Some(rest) = s.strip_suffix("::") {
        s = rest;
    }
    if s.is_empty() && (name.starts_with("::") || name.starts_with("main::")) {
        "main"
    } else {
        s
    }
}

fn universal_isa(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(vm.heap.alloc_str_val(""));
    }
    let inv = args[0];
    let target_name = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
    let pkg = if let Some(tid) = inv.as_blessable_or_target(&vm.heap) {
        match vm.heap.blessed(tid) {
            Some(p) => p,
            None if matches!(vm.heap.get(tid), Some(HeapObj::Regex(_))) => {
                vm.interner.intern("Regexp")
            }
            None => {
                let rt = vm.heap.reftype_str(tid);
                return Ok(if rt == target_name {
                    Value::ONE
                } else {
                    vm.heap.alloc_str_val("")
                });
            }
        }
    } else {
        let s = inv.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if s.is_empty() {
            return Ok(vm.heap.alloc_str_val(""));
        }
        vm.interner.intern(normalize_pkg_name(&s))
    };
    let mro = vm.linear_isa(pkg);
    let target_equivs = vm.stash_equiv_names(&target_name);
    let hit = mro.iter().any(|&p| {
        let ps = normalize_pkg_name(vm.interner.resolve(p));
        target_equivs.iter().any(|te| te == ps)
    }) || inv
        .as_blessable_or_target(&vm.heap)
        .is_some_and(|tid| vm.heap.reftype_str(tid) == target_name);
    Ok(if hit { Value::ONE } else { vm.heap.alloc_str_val("") })
}

fn universal_can(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let inv = args[0];
    let method_name = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
    if method_name.contains('\0') || method_name.contains("::") {
        return Ok(Value::UNDEF);
    }
    let msym = vm.interner.intern(&method_name);
    let pkg = if let Some(tid) = inv.as_blessable_or_target(&vm.heap) {
        match vm.heap.blessed(tid) {
            Some(p) => p,
            None if matches!(vm.heap.get(tid), Some(HeapObj::Regex(_))) => {
                vm.interner.intern("Regexp")
            }
            None if matches!(vm.heap.get(tid), Some(HeapObj::Glob(g)) if g.io.is_some())
                || matches!(vm.heap.get(tid), Some(HeapObj::Io(_))) =>
            {
                let _ = crate::stdlib::require_module(vm, "IO::File");
                vm.interner.intern("IO::File")
            }
            None => return Ok(Value::UNDEF),
        }
    } else if let Some(hid) = inv.deref_cell(&vm.heap).as_heap().filter(|id| {
        matches!(vm.heap.get(*id), Some(HeapObj::Glob(g)) if g.io.is_some())
            || matches!(vm.heap.get(*id), Some(HeapObj::Io(_)))
    }) {
        if let Some(p) = vm.heap.blessed(hid) {
            p
        } else {
            let _ = crate::stdlib::require_module(vm, "IO::File");
            vm.interner.intern("IO::File")
        }
    } else {
        let s = inv.to_perl_string(&vm.heap, &vm.interner).into_owned();
        let norm = normalize_pkg_name(&s);
        let sym = vm.interner.intern(norm);
        let cur_pkg = vm.current_package();
        let has_io = matches!(s.as_str(), "STDIN" | "STDOUT" | "STDERR")
            || vm.stashes.get(&(cur_pkg, sym)).and_then(|&gid| match vm.heap.get(gid) { Some(HeapObj::Glob(g)) => g.io, _ => None }).is_some()
            || vm.stashes.get(&(SymId::MAIN, sym)).and_then(|&gid| match vm.heap.get(gid) { Some(HeapObj::Glob(g)) => g.io, _ => None }).is_some();
        if has_io {
            let _ = crate::stdlib::require_module(vm, "IO::File");
            vm.interner.intern("IO::File")
        } else {
            sym
        }
    };
    let mro = vm.linear_isa(pkg);
    for cls in mro {
        if let Some(code) = vm.find_sub_in_pkg(cls, msym) {
            vm.heap.retain(code);
            return Ok(code);
        }
    }
    Ok(Value::UNDEF)
}

fn universal_does(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() {
        return Err(vm.err_at_cur("Usage: UNIVERSAL::DOES(invocant, role)"));
    }
    let inv = args[0];
    if let Some(tid) = inv.as_blessable_or_target(&vm.heap) {
        if vm.heap.blessed(tid).is_none() && !matches!(vm.heap.get(tid), Some(HeapObj::Regex(_))) {
            return Err(format!(
                "Can't call method \"DOES\" on unblessed reference at {} line {}.\n",
                vm.current_file(),
                vm.current_line()
            ));
        }
    }
    universal_isa(vm, args, _ctx)
}

fn is_list_builtin(bid: BuiltinId) -> bool {
    matches!(
        bid,
        BuiltinId::Split
            | BuiltinId::Reverse
            | BuiltinId::Keys
            | BuiltinId::Values
            | BuiltinId::Each
            | BuiltinId::Splice
            | BuiltinId::Unpack
            | BuiltinId::Stat
            | BuiltinId::Lstat
            | BuiltinId::Readdir
            | BuiltinId::Glob
            | BuiltinId::Localtime
            | BuiltinId::Gmtime
            | BuiltinId::Caller
            | BuiltinId::Times
            | BuiltinId::Readpipe
            | BuiltinId::Getpwent
            | BuiltinId::Getpwnam
            | BuiltinId::Getpwuid
            | BuiltinId::Getgrent
            | BuiltinId::Getgrnam
            | BuiltinId::Getgrgid
            | BuiltinId::Gethostent
            | BuiltinId::Gethostbyname
            | BuiltinId::Gethostbyaddr
            | BuiltinId::Getnetent
            | BuiltinId::Getnetbyname
            | BuiltinId::Getnetbyaddr
            | BuiltinId::Getprotoent
            | BuiltinId::Getprotobyname
            | BuiltinId::Getprotobynumber
            | BuiltinId::Getservent
            | BuiltinId::Getservbyname
            | BuiltinId::Getservbyport
    )
}

pub struct PendingMatchVars {
    pub text_val: Value,
    pub full_span: (usize, usize),
    pub cap_spans: Vec<Option<(usize, usize)>>,
    pub preserve_match: bool,
}

pub struct MatchInfo {
    pub amp_vars: Option<(String, String, String)>,
    pub named: Vec<(String, Option<String>)>,
    pub offsets: Option<(Vec<Option<i64>>, Vec<Option<i64>>)>,
    pub lazy_span: Option<((usize, usize), Vec<Option<(usize, usize)>>)>,
    pub preserve_match: bool,
}

fn spans_to_char_offsets(
    text: &str,
    full_span: (usize, usize),
    captures: &[Option<(usize, usize)>],
) -> (Vec<Option<i64>>, Vec<Option<i64>>) {
    let mut starts = Vec::with_capacity(1 + captures.len());
    let mut ends = Vec::with_capacity(1 + captures.len());
    if text.is_ascii() {
        starts.push(Some(full_span.0 as i64));
        ends.push(Some(full_span.1 as i64));
        for &c in captures {
            match c {
                Some((s, e)) => {
                    starts.push(Some(s as i64));
                    ends.push(Some(e as i64));
                }
                None => {
                    starts.push(None);
                    ends.push(None);
                }
            }
        }
    } else {
        let b2c = |b: usize| text[..b.min(text.len())].chars().count() as i64;
        starts.push(Some(b2c(full_span.0)));
        ends.push(Some(b2c(full_span.1)));
        for &c in captures {
            match c {
                Some((s, e)) => {
                    starts.push(Some(b2c(s)));
                    ends.push(Some(b2c(e)));
                }
                None => {
                    starts.push(None);
                    ends.push(None);
                }
            }
        }
    }
    (starts, ends)
}

#[derive(Copy, Clone)]
enum ReplPart<'a> {
    Lit(&'a str),
    FullMatch,
    Group(usize),
}

enum ParsedRepl<'a> {
    Inline([ReplPart<'a>; 8], usize),
    Heap(Vec<ReplPart<'a>>),
}

impl<'a> ParsedRepl<'a> {
    #[inline(always)]
    pub fn as_slice(&self) -> &[ReplPart<'a>] {
        match self {
            ParsedRepl::Inline(arr, n) => &arr[..*n],
            ParsedRepl::Heap(v) => v.as_slice(),
        }
    }
}

#[inline(always)]
fn push_repl_part<'a>(
    arr: &mut [ReplPart<'a>; 8],
    len: &mut usize,
    heap: &mut Option<Vec<ReplPart<'a>>>,
    part: ReplPart<'a>,
) {
    if let Some(v) = heap {
        v.push(part);
    } else if *len < 8 {
        arr[*len] = part;
        *len += 1;
    } else {
        let mut v = Vec::with_capacity(16);
        v.extend_from_slice(&arr[..8]);
        v.push(part);
        *heap = Some(v);
    }
}

#[inline]
fn parse_subst_repl<'a>(repl: &'a str) -> ParsedRepl<'a> {
    let bytes = repl.as_bytes();
    let mut arr = [ReplPart::FullMatch; 8];
    let mut alen = 0usize;
    let mut heap: Option<Vec<ReplPart<'a>>> = None;
    let mut lit_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if i > lit_start {
                push_repl_part(&mut arr, &mut alen, &mut heap, ReplPart::Lit(&repl[lit_start..i]));
            }
            i += 1;
            let esc = match bytes[i] {
                b'n' => "\n",
                b't' => "\t",
                b'r' => "\r",
                _ => &repl[i..i + 1],
            };
            push_repl_part(&mut arr, &mut alen, &mut heap, ReplPart::Lit(esc));
            i += 1;
            lit_start = i;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'&' {
                if i > lit_start {
                    push_repl_part(&mut arr, &mut alen, &mut heap, ReplPart::Lit(&repl[lit_start..i]));
                }
                push_repl_part(&mut arr, &mut alen, &mut heap, ReplPart::FullMatch);
                i += 2;
                lit_start = i;
                continue;
            }
            if bytes[i + 1].is_ascii_digit() {
                if i > lit_start {
                    push_repl_part(&mut arr, &mut alen, &mut heap, ReplPart::Lit(&repl[lit_start..i]));
                }
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                let idx: usize = repl[i + 1..j].parse().unwrap_or(0);
                push_repl_part(&mut arr, &mut alen, &mut heap, ReplPart::Group(idx));
                i = j;
                lit_start = i;
                continue;
            }
        }
        i += 1;
    }
    if lit_start < bytes.len() {
        push_repl_part(&mut arr, &mut alen, &mut heap, ReplPart::Lit(&repl[lit_start..]));
    }
    if let Some(v) = heap {
        ParsedRepl::Heap(v)
    } else {
        ParsedRepl::Inline(arr, alen)
    }
}

#[inline(always)]
pub fn set_capture_in_place(last_captures: &mut CaptureBuf, idx: usize, slice: Option<&str>) {
    last_captures.set(idx, slice);
}

#[inline(never)]
pub fn try_fast_substr_void_4arg(
    heap: &mut Heap,
    list_buf: &mut Vec<Value>,
    const_str_vals: &[Value],
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
) -> bool {
    let a0 = list_buf[0];
    let off_v = list_buf[1];
    let len_v = list_buf[2];
    let repl_v = list_buf[3];
    let (Some(mut offset), Some(len)) = (off_v.as_inline_int(), len_v.as_inline_int()) else {
        return false;
    };
    let mut rbuf = [0u8; 64];
    let repl_len: usize = if let Some((b, l)) = repl_v.as_small_str() {
        if !b[..l].is_ascii() {
            return false;
        }
        rbuf[..l].copy_from_slice(&b[..l]);
        l
    } else if let Some(rid) = repl_v.as_heap() {
        match heap.get(rid) {
            Some(HeapObj::Str(rs)) if rs.is_ascii() && rs.len() <= 64 => {
                let l = rs.len();
                rbuf[..l].copy_from_slice(rs.as_bytes());
                l
            }
            _ => return false,
        }
    } else {
        return false;
    };
    let (is_cell, inner) = match a0.as_heap().and_then(|id| heap.get(id)) {
        Some(HeapObj::ScalarCell(inner)) => (true, *inner),
        _ => (false, a0),
    };
    let Some(sid) = inner.as_heap() else {
        return false;
    };
    let can_mutate = heap.rc_of(sid) == 1
        || (!is_cell && heap.rc_of(sid) <= 3 && !const_str_vals.contains(&inner));
    if !can_mutate {
        return false;
    }
    let sgen = heap.slot_gen(sid);
    let cached_ascii = *ascii_str_cache;
    let Some(HeapObj::Str(ref mut s)) = heap.get_mut(sid) else {
        return false;
    };
    let slen = s.len();
    if cached_ascii != Some((sid, sgen, slen)) {
        if !s.is_ascii() {
            return false;
        }
        *ascii_str_cache = Some((sid, sgen, slen));
    }
    let total = slen as i64;
    if offset > total || (offset < 0 && total + offset < 0) {
        return false;
    }
    if offset < 0 {
        offset = (total + offset).max(0);
    }
    let start = (offset as usize).min(slen);
    let end = if len < 0 {
        (total + len).max(start as i64) as usize
    } else {
        (start as i64 + len).min(total) as usize
    };
    let end = end.max(start);
    if end - start != repl_len {
        return false;
    }
    unsafe {
        s.as_bytes_mut()[start..end].copy_from_slice(&rbuf[..repl_len]);
    }
    for a in list_buf.drain(..) {
        if a.is_heap() {
            heap.release(a);
        }
    }
    true
}

#[inline(never)]
pub fn try_fast_substr_3arg_fast(
    heap: &mut Heap,
    list_buf: &mut Vec<Value>,
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
) -> Option<Value> {
    let a0 = list_buf[0];
    let off_v = list_buf[1];
    let len_v = list_buf[2];
    let (Some(mut offset), Some(len)) = (off_v.as_inline_int(), len_v.as_inline_int()) else {
        return None;
    };
    let inner = match a0.as_heap().and_then(|id| heap.get(id)) {
        Some(HeapObj::ScalarCell(iv)) => *iv,
        _ => a0,
    };
    if let Some(sid) = inner.as_heap() {
        if offset >= 0 && len >= 0 {
            let (start, end) = heap.utf8_substr_range(sid, offset as usize, Some(len as usize))?;
            if heap.str_is_ascii(sid) == Some(true) {
                if let Some(HeapObj::Str(s)) = heap.get(sid) {
                    *ascii_str_cache = Some((sid, heap.slot_gen(sid), s.len()));
                }
            }
            let slice_len = end - start;
            let out = if slice_len <= 6 {
                let Some(HeapObj::Str(s)) = heap.get(sid) else {
                    return None;
                };
                unsafe { Value::from_small_bytes_unchecked(&s.as_bytes()[start..end]) }
            } else {
                let owned = match heap.get(sid) {
                    Some(HeapObj::Str(s)) => s[start..end].to_owned(),
                    _ => return None,
                };
                heap.alloc_str(owned)
            };
            for a in list_buf.drain(..) {
                if a.is_heap() {
                    heap.release(a);
                }
            }
            return Some(out);
        }
        if heap.str_is_ascii(sid) != Some(true) {
            return None;
        }
        let (start, end) = {
            let Some(HeapObj::Str(s)) = heap.get(sid) else {
                return None;
            };
            let slen = s.len();
            let total = slen as i64;
            if offset > total || (offset < 0 && total + offset < 0) {
                return None;
            }
            if offset < 0 {
                offset = (total + offset).max(0);
            }
            let start = (offset as usize).min(slen);
            let end = if len < 0 {
                (total + len).max(start as i64) as usize
            } else {
                (start as i64 + len).min(total) as usize
            };
            (start, end.max(start))
        };
        let slice_len = end - start;
        let out = if slice_len <= 6 {
            let Some(HeapObj::Str(s)) = heap.get(sid) else {
                return None;
            };
            unsafe { Value::from_small_bytes_unchecked(&s.as_bytes()[start..end]) }
        } else {
            let owned = match heap.get(sid) {
                Some(HeapObj::Str(s)) => s[start..end].to_owned(),
                _ => return None,
            };
            heap.alloc_str(owned)
        };
        for a in list_buf.drain(..) {
            if a.is_heap() {
                heap.release(a);
            }
        }
        return Some(out);
    }
    let Some((b, l)) = inner.as_small_str() else {
        return None;
    };
    if !b[..l].is_ascii() {
        return None;
    }
    let slen = l;
    let total = slen as i64;
    if offset > total || (offset < 0 && total + offset < 0) {
        return None;
    }
    if offset < 0 {
        offset = (total + offset).max(0);
    }
    let start = (offset as usize).min(slen);
    let end = if len < 0 {
        (total + len).max(start as i64) as usize
    } else {
        (start as i64 + len).min(total) as usize
    };
    let end = end.max(start);
    let out = unsafe { Value::from_small_bytes_unchecked(&b[start..end]) };
    for a in list_buf.drain(..) {
        if a.is_heap() {
            heap.release(a);
        }
    }
    Some(out)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn exec_match_scalar_borrowed(
    rx: &CompiledRegex,
    text: &str,
    pos_info: Option<(PosKey, u64)>,
    uses_match_vars: bool,
    last_captures: &mut CaptureBuf,
    last_match_pos: &mut usize,
    pos_map: &mut PosTable,
    bytes_capture_locs: &mut Option<(usize, regex::bytes::CaptureLocations)>,
    known_ascii: Option<bool>,
) -> (bool, Option<MatchInfo>) {
    let f = EXEC_MATCH_HOT.get().expect("perlrs-vm-hot exec_match hook not registered");
    f(rx, text, pos_info, uses_match_vars, last_captures, last_match_pos, pos_map, bytes_capture_locs, known_ascii)
}

#[inline(always)]
fn match_two_class_adjacent(
    hay: &[u8],
    start: usize,
    class1: &[bool; 256],
    class2: &[bool; 256],
) -> Option<((usize, usize), (usize, usize), (usize, usize))> {
    let len = hay.len();
    let mut i = start;
    while i < len {
        if !unsafe { *class1.get_unchecked(*hay.get_unchecked(i) as usize) } {
            i += 1;
            continue;
        }
        let c1_start = i;
        i += 1;
        while i < len && unsafe { *class1.get_unchecked(*hay.get_unchecked(i) as usize) } {
            i += 1;
        }
        let c1_end = i;
        if c1_end >= len {
            return None;
        }
        if !unsafe { *class2.get_unchecked(*hay.get_unchecked(c1_end) as usize) } {
            i = c1_end + 1;
            continue;
        }
        let mut c2_end = c1_end + 1;
        while c2_end < len && unsafe { *class2.get_unchecked(*hay.get_unchecked(c2_end) as usize) } {
            c2_end += 1;
        }
        return Some(((c1_start, c2_end), (c1_start, c1_end), (c1_end, c2_end)));
    }
    None
}

#[inline(always)]
fn match_two_class_inline(
    hay: &[u8],
    start: usize,
    class1: &[bool; 256],
    sep: &[u8],
    class2: &[bool; 256],
) -> Option<((usize, usize), (usize, usize), (usize, usize))> {
    let len = hay.len();
    let slen = sep.len();
    let mut i = start;
    while i < len {
        if !unsafe { *class1.get_unchecked(*hay.get_unchecked(i) as usize) } {
            i += 1;
            continue;
        }
        let c1_start = i;
        i += 1;
        while i < len && unsafe { *class1.get_unchecked(*hay.get_unchecked(i) as usize) } {
            i += 1;
        }
        let c1_end = i;
        let sep_end = c1_end + slen;
        if sep_end >= len {
            return None;
        }
        if slen > 0 && &hay[c1_end..sep_end] != sep {
            continue;
        }
        if !unsafe { *class2.get_unchecked(*hay.get_unchecked(sep_end) as usize) } {
            continue;
        }
        let mut c2_end = sep_end + 1;
        while c2_end < len && unsafe { *class2.get_unchecked(*hay.get_unchecked(c2_end) as usize) } {
            c2_end += 1;
        }
        return Some(((c1_start, c2_end), (c1_start, c1_end), (sep_end, c2_end)));
    }
    None
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn exec_subst_two_class(
    text: &str,
    repl: &str,
    class1: &[bool; 256],
    sep: &[u8],
    class2: &[bool; 256],
    global: bool,
    need_match_vars: bool,
    last_captures: &mut CaptureBuf,
) -> (Option<String>, usize, Option<MatchInfo>) {
    let bytes = text.as_bytes();
    let sep_empty = sep.is_empty();
    let first = if sep_empty {
        match_two_class_adjacent(bytes, 0, class1, class2)
    } else {
        match_two_class_inline(bytes, 0, class1, sep, class2)
    };
    let Some(first) = first else {
        return (None, 0, None);
    };
    let rb = repl.as_bytes();
    let fast_swap_5b = if sep_empty
        && rb.len() == 5
        && rb[0] == b'$'
        && rb[1] == b'2'
        && rb[3] == b'$'
        && rb[4] == b'1'
        && rb[2].is_ascii()
        && rb[2] != b'$'
        && rb[2] != b'\\'
        && rb[2] != b'{'
    {
        Some(rb[2])
    } else {
        None
    };
    let mut pos = 0usize;
    let mut count = 0usize;
    let mut cur = first;
    if let Some(sep_ch) = fast_swap_5b {
        #[inline]
        fn class_contiguous_range(cls: &[bool; 256]) -> Option<(u8, u8)> {
            let mut lo = 256usize;
            let mut hi = 0usize;
            let mut count = 0usize;
            for (i, &b) in cls.iter().enumerate() {
                if b {
                    if lo == 256 {
                        lo = i;
                    }
                    hi = i;
                    count += 1;
                }
            }
            if count > 0 && hi - lo + 1 == count {
                Some((lo as u8, (hi - lo) as u8))
            } else {
                None
            }
        }
        let len = bytes.len();
        let src_ptr = bytes.as_ptr();
        let mut out = Vec::<u8>::with_capacity(len + (len >> 1));
        let base_ptr = out.as_mut_ptr();
        let mut dst = base_ptr;
        let ((mut last_s, mut last_e), mut last_c1, mut last_c2) = cur;
        unsafe {
            if last_s > 0 {
                std::ptr::copy_nonoverlapping(src_ptr, dst, last_s);
                dst = dst.add(last_s);
            }
            let n2 = last_c2.1 - last_c2.0;
            std::ptr::copy_nonoverlapping(src_ptr.add(last_c2.0), dst, n2);
            dst = dst.add(n2);
            *dst = sep_ch;
            dst = dst.add(1);
            let n1 = last_c1.1 - last_c1.0;
            std::ptr::copy_nonoverlapping(src_ptr.add(last_c1.0), dst, n1);
            dst = dst.add(n1);
        }
        count = 1;
        let mut i = last_e;
        if global {
            if let (Some((lo1, sp1)), Some((lo2, sp2))) = (
                class_contiguous_range(class1),
                class_contiguous_range(class2),
            ) {
                unsafe {
                    while i < len {
                        let b = *src_ptr.add(i);
                        if b.wrapping_sub(lo1) > sp1 {
                            *dst = b;
                            dst = dst.add(1);
                            i += 1;
                            continue;
                        }
                        let c1_start = i;
                        i += 1;
                        while i < len && (*src_ptr.add(i)).wrapping_sub(lo1) <= sp1 {
                            i += 1;
                        }
                        let c1_end = i;
                        if c1_end >= len || (*src_ptr.add(c1_end)).wrapping_sub(lo2) > sp2 {
                            let flen = c1_end - c1_start;
                            std::ptr::copy_nonoverlapping(src_ptr.add(c1_start), dst, flen);
                            dst = dst.add(flen);
                            if c1_end < len {
                                *dst = *src_ptr.add(c1_end);
                                dst = dst.add(1);
                                i = c1_end + 1;
                            }
                            continue;
                        }
                        let mut c2_end = c1_end + 1;
                        while c2_end < len && (*src_ptr.add(c2_end)).wrapping_sub(lo2) <= sp2 {
                            c2_end += 1;
                        }
                        let n2 = c2_end - c1_end;
                        std::ptr::copy_nonoverlapping(src_ptr.add(c1_end), dst, n2);
                        dst = dst.add(n2);
                        *dst = sep_ch;
                        dst = dst.add(1);
                        let n1 = c1_end - c1_start;
                        std::ptr::copy_nonoverlapping(src_ptr.add(c1_start), dst, n1);
                        dst = dst.add(n1);
                        count += 1;
                        last_s = c1_start;
                        last_e = c2_end;
                        last_c1 = (c1_start, c1_end);
                        last_c2 = (c1_end, c2_end);
                        i = c2_end;
                    }
                }
            } else {
                unsafe {
                    while i < len {
                        let b = *src_ptr.add(i);
                        if !*class1.get_unchecked(b as usize) {
                            *dst = b;
                            dst = dst.add(1);
                            i += 1;
                            continue;
                        }
                        let c1_start = i;
                        i += 1;
                        while i < len && *class1.get_unchecked(*src_ptr.add(i) as usize) {
                            i += 1;
                        }
                        let c1_end = i;
                        if c1_end >= len || !*class2.get_unchecked(*src_ptr.add(c1_end) as usize) {
                            let flen = c1_end - c1_start;
                            std::ptr::copy_nonoverlapping(src_ptr.add(c1_start), dst, flen);
                            dst = dst.add(flen);
                            if c1_end < len {
                                *dst = *src_ptr.add(c1_end);
                                dst = dst.add(1);
                                i = c1_end + 1;
                            }
                            continue;
                        }
                        let mut c2_end = c1_end + 1;
                        while c2_end < len && *class2.get_unchecked(*src_ptr.add(c2_end) as usize) {
                            c2_end += 1;
                        }
                        let n2 = c2_end - c1_end;
                        std::ptr::copy_nonoverlapping(src_ptr.add(c1_end), dst, n2);
                        dst = dst.add(n2);
                        *dst = sep_ch;
                        dst = dst.add(1);
                        let n1 = c1_end - c1_start;
                        std::ptr::copy_nonoverlapping(src_ptr.add(c1_start), dst, n1);
                        dst = dst.add(n1);
                        count += 1;
                        last_s = c1_start;
                        last_e = c2_end;
                        last_c1 = (c1_start, c1_end);
                        last_c2 = (c1_end, c2_end);
                        i = c2_end;
                    }
                }
            }
        } else if i < len {
            let rem = len - i;
            unsafe {
                std::ptr::copy_nonoverlapping(src_ptr.add(i), dst, rem);
                dst = dst.add(rem);
            }
        }
        unsafe {
            out.set_len(dst.offset_from(base_ptr) as usize);
        }
        let buf = unsafe { String::from_utf8_unchecked(out) };
        last_captures.set_len(2);
        set_capture_in_place(last_captures, 0, Some(&text[last_c1.0..last_c1.1]));
        set_capture_in_place(last_captures, 1, Some(&text[last_c2.0..last_c2.1]));
        let info = if need_match_vars {
            Some(MatchInfo {
                amp_vars: Some((text[..last_s].to_owned(), text[last_s..last_e].to_owned(), text[last_e..].to_owned())),
                named: Vec::new(),
                offsets: Some(spans_to_char_offsets(text, (last_s, last_e), &[Some(last_c1), Some(last_c2)])),
                lazy_span: None,
                preserve_match: false,
            })
        } else {
            None
        };
        return (Some(buf), count, info);
    }
    let parsed = parse_subst_repl(repl);
    let parts = parsed.as_slice();
    let mut out = Vec::<u8>::with_capacity(text.len() + (text.len() >> 2));
    if let [ReplPart::Group(g1 @ 1..=2), ReplPart::Lit(lit), ReplPart::Group(g2 @ 1..=2)] = *parts {
        let lit_b = lit.as_bytes();
        let lit_len = lit_b.len();
        loop {
            let (full, c1, c2) = cur;
            let (s, e) = full;
            let s1 = if g1 == 1 { &text[c1.0..c1.1] } else { &text[c2.0..c2.1] }.as_bytes();
            let s2 = if g2 == 1 { &text[c1.0..c1.1] } else { &text[c2.0..c2.1] }.as_bytes();
            let p_len = s - pos;
            let need = p_len + s1.len() + lit_len + s2.len();
            let cur_len = out.len();
            if out.capacity() - cur_len < need {
                out.reserve(need);
            }
            unsafe {
                let mut dst = out.as_mut_ptr().add(cur_len);
                std::ptr::copy_nonoverlapping(text[pos..s].as_ptr(), dst, p_len);
                dst = dst.add(p_len);
                std::ptr::copy_nonoverlapping(s1.as_ptr(), dst, s1.len());
                dst = dst.add(s1.len());
                std::ptr::copy_nonoverlapping(lit_b.as_ptr(), dst, lit_len);
                dst = dst.add(lit_len);
                std::ptr::copy_nonoverlapping(s2.as_ptr(), dst, s2.len());
                out.set_len(cur_len + need);
            }
            count += 1;
            pos = e;
            if !global {
                break;
            }
            let nxt_opt = if sep_empty {
                match_two_class_adjacent(bytes, pos, class1, class2)
            } else {
                match_two_class_inline(bytes, pos, class1, sep, class2)
            };
            let Some(nxt) = nxt_opt else {
                break;
            };
            cur = nxt;
        }
    } else {
        loop {
            let (full, c1, c2) = cur;
            let (s, e) = full;
            out.extend_from_slice(text[pos..s].as_bytes());
            for p in parts {
                match *p {
                    ReplPart::Lit(lit) => out.extend_from_slice(lit.as_bytes()),
                    ReplPart::FullMatch => out.extend_from_slice(text[s..e].as_bytes()),
                    ReplPart::Group(1) => out.extend_from_slice(text[c1.0..c1.1].as_bytes()),
                    ReplPart::Group(2) => out.extend_from_slice(text[c2.0..c2.1].as_bytes()),
                    ReplPart::Group(_) => {}
                }
            }
            count += 1;
            pos = e;
            if !global {
                break;
            }
            let Some(nxt) = match_two_class_inline(bytes, pos, class1, sep, class2) else {
                break;
            };
            cur = nxt;
        }
    }
    if pos < text.len() {
        out.extend_from_slice(text[pos..].as_bytes());
    }
    let buf = unsafe { String::from_utf8_unchecked(out) };
    let ((s, e), c1, c2) = cur;
    last_captures.set_len(2);
    set_capture_in_place(last_captures, 0, Some(&text[c1.0..c1.1]));
    set_capture_in_place(last_captures, 1, Some(&text[c2.0..c2.1]));
    let info = if need_match_vars {
        Some(MatchInfo {
            amp_vars: Some((text[..s].to_owned(), text[s..e].to_owned(), text[e..].to_owned())),
            named: Vec::new(),
            offsets: Some(spans_to_char_offsets(text, (s, e), &[Some(c1), Some(c2)])),
            lazy_span: None,
            preserve_match: false,
        })
    } else {
        None
    };
    (Some(buf), count, info)
}

#[inline(never)]
pub fn exec_subst_pure(
    rx: &CompiledRegex,
    text: &str,
    repl: &str,
    need_match_vars: bool,
    last_captures: &mut CaptureBuf,
) -> (Option<String>, usize, Option<MatchInfo>) {
    // Fast O(N) zero-clone path for global literal replacements on the linear-time DFA engine.
    if rx.flags.global && !repl.contains('$') && !repl.contains('\\') {
        if let crate::regex_engine::RegexBackend::Literal(finder) = &rx.backend {
            let mut pos = 0usize;
            let mut count = 0usize;
            let mut last_span: Option<(usize, usize)> = None;
            let mut out: Option<String> = None;
            let nlen = finder.needle().len();
            while let Some(rel) = finder.find(&text.as_bytes()[pos..]) {
                let s = pos + rel;
                let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
                buf.push_str(&text[pos..s]);
                buf.push_str(repl);
                pos = s + nlen;
                count += 1;
                last_span = Some((s, pos));
            }
            if count == 0 {
                return (None, 0, None);
            }
            if let Some(ref mut buf) = out {
                if pos < text.len() {
                    buf.push_str(&text[pos..]);
                }
            }
            last_captures.clear();
            let info = if need_match_vars {
                last_span.map(|(s, e)| MatchInfo {
                    amp_vars: Some((text[..s].to_owned(), text[s..e].to_owned(), text[e..].to_owned())),
                    named: Vec::new(),
                    offsets: Some(spans_to_char_offsets(text, (s, e), &[])),
                    lazy_span: None,
                    preserve_match: rx.flags.preserve_match,
                })
            } else {
                None
            };
            return (out, count, info);
        }
        if let crate::regex_engine::RegexBackend::BytesFast { re, .. } = &rx.backend {
            if text.is_ascii() {
                let mut pos = 0usize;
                let mut count = 0usize;
                let mut last_span: Option<(usize, usize)> = None;
                let mut out: Option<String> = None;
                for m in re.find_iter(text.as_bytes()) {
                    let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
                    buf.push_str(&text[pos..m.start()]);
                    buf.push_str(repl);
                    pos = m.end();
                    count += 1;
                    last_span = Some((m.start(), m.end()));
                }
                if count == 0 {
                    return (None, 0, None);
                }
                if let Some(ref mut buf) = out {
                    if pos < text.len() {
                        buf.push_str(&text[pos..]);
                    }
                }
                let info = if let Some((s, e)) = last_span {
                    let mut named = Vec::new();
                    if re.captures_len() > 1 {
                        if let Some(m) = rx.find_from(text, s) {
                            let nc = m.captures.len();
                            last_captures.set_len(nc);
                            for (i, c) in m.captures.iter().enumerate() {
                                set_capture_in_place(last_captures, i, c.map(|(cs, ce)| &text[cs..ce]));
                            }
                            named = m.named;
                        }
                    } else {
                        last_captures.clear();
                    }
                    if need_match_vars || !named.is_empty() {
                        let amp_vars = if need_match_vars {
                            Some((text[..s].to_owned(), text[s..e].to_owned(), text[e..].to_owned()))
                        } else {
                            None
                        };
                        Some(MatchInfo { amp_vars, named, offsets: None, lazy_span: None, preserve_match: rx.flags.preserve_match })
                    } else {
                        None
                    }
                } else {
                    None
                };
                return (out, count, info);
            }
        }
        let fast_re: Option<&regex::Regex> = match &rx.backend {
            crate::regex_engine::RegexBackend::Fast(re) => Some(re),
            crate::regex_engine::RegexBackend::AsciiFast { .. } if text.is_ascii() => {
                rx.get_or_upgrade_ascii_re(text.len())
            }
            _ => None,
        };
        if let Some(re) = fast_re {
            let mut pos = 0usize;
            let mut count = 0usize;
            let mut last_span: Option<(usize, usize)> = None;
            let mut out: Option<String> = None;
            for m in re.find_iter(text) {
                let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
                buf.push_str(&text[pos..m.start()]);
                buf.push_str(repl);
                pos = m.end();
                count += 1;
                last_span = Some((m.start(), m.end()));
            }
            if count == 0 {
                return (None, 0, None);
            }
            if let Some(ref mut buf) = out {
                if pos < text.len() {
                    buf.push_str(&text[pos..]);
                }
            }
            let info = if let Some((s, e)) = last_span {
                let mut named = Vec::new();
                if re.captures_len() > 1 {
                    if let Some(m) = rx.find_from(text, s) {
                        let nc = m.captures.len();
                        last_captures.set_len(nc);
                        for (i, c) in m.captures.iter().enumerate() {
                            set_capture_in_place(last_captures, i, c.map(|(cs, ce)| &text[cs..ce]));
                        }
                        named = m.named;
                    }
                } else {
                    last_captures.clear();
                }
                if need_match_vars || !named.is_empty() {
                    let amp_vars = if need_match_vars {
                        Some((text[..s].to_owned(), text[s..e].to_owned(), text[e..].to_owned()))
                    } else {
                        None
                    };
                    Some(MatchInfo { amp_vars, named, offsets: None, lazy_span: None, preserve_match: rx.flags.preserve_match })
                } else {
                    None
                }
            } else {
                None
            };
            return (out, count, info);
        }
    }

    // Fast zero-alloc capture-substitution path for ASCII `TwoClassCapture`.
    if let crate::regex_engine::RegexBackend::TwoClassCapture {
        class1,
        sep,
        class2,
        ..
    } = &rx.backend
    {
        if text.is_ascii() {
            return exec_subst_two_class(
                text,
                repl,
                class1,
                sep,
                class2,
                rx.flags.global,
                need_match_vars,
                last_captures,
            );
        }
    }

    // Fast zero-alloc capture-substitution path using pre-parsed ReplPart + reused CaptureLocations.
    let fast_cap_re: Option<&regex::Regex> = match &rx.backend {
        crate::regex_engine::RegexBackend::Fast(re) => Some(re),
        crate::regex_engine::RegexBackend::AsciiFast { .. } if text.is_ascii() => {
            rx.get_or_upgrade_ascii_re(text.len())
        }
        _ => None,
    };
    if let Some(re) = fast_cap_re {
        let parsed = parse_subst_repl(repl);
        let parts = parsed.as_slice();
        let mut locs_ref = rx.capture_locs.borrow_mut();
        let locs = locs_ref.get_or_insert_with(|| re.capture_locations());
        let mut pos = 0usize;
        let mut count = 0usize;
        let mut last_full: Option<(usize, usize)> = None;
        let mut out: Option<String> = None;
        while let Some(m) = re.captures_read_at(locs, text, pos) {
            let (s, e) = (m.start(), m.end());
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len() + text.len() / 8));
            buf.push_str(&text[pos..s]);
            for p in parts {
                match *p {
                    ReplPart::Lit(lit) => buf.push_str(lit),
                    ReplPart::FullMatch => buf.push_str(&text[s..e]),
                    ReplPart::Group(idx) => {
                        if idx >= 1 {
                            if let Some((cs, ce)) = locs.get(idx) {
                                buf.push_str(&text[cs..ce]);
                            }
                        }
                    }
                }
            }
            count += 1;
            last_full = Some((s, e));
            if e == s {
                if e >= text.len() {
                    pos = text.len();
                    break;
                }
                let ch = text[e..].chars().next().unwrap();
                buf.push(ch);
                pos = e + ch.len_utf8();
            } else {
                pos = e;
            }
            if !rx.flags.global {
                break;
            }
        }
        if count == 0 {
            return (None, 0, None);
        }
        if let Some(ref mut buf) = out {
            if pos < text.len() {
                buf.push_str(&text[pos..]);
            }
        }
        let info = last_full.and_then(|(s, e)| {
            let ncaps = re.captures_len();
            if ncaps > 1 {
                let nc = ncaps - 1;
                last_captures.set_len(nc);
                for i in 0..nc {
                    set_capture_in_place(last_captures, i, locs.get(i + 1).map(|(cs, ce)| &text[cs..ce]));
                }
            } else {
                last_captures.clear();
            }
            let mut named = Vec::new();
            for (idx, name_opt) in rx.capture_names.iter().enumerate() {
                if let Some(ref name) = name_opt {
                    named.push((
                        name.clone(),
                        locs.get(idx + 1).map(|(cs, ce)| text[cs..ce].to_owned()),
                    ));
                }
            }
            if need_match_vars || !named.is_empty() {
                let amp_vars = if need_match_vars {
                    Some((text[..s].to_owned(), text[s..e].to_owned(), text[e..].to_owned()))
                } else {
                    None
                };
                Some(MatchInfo { amp_vars, named, offsets: None, lazy_span: None, preserve_match: rx.flags.preserve_match })
            } else {
                None
            }
        });
        return (out, count, info);
    }

    if let crate::regex_engine::RegexBackend::BytesFast { re, .. } = &rx.backend {
        if text.is_ascii() {
            let parsed = parse_subst_repl(repl);
            let parts = parsed.as_slice();
            let mut locs = re.capture_locations();
            let bytes = text.as_bytes();
            let mut pos = 0usize;
            let mut count = 0usize;
            let mut last_full: Option<(usize, usize)> = None;
            let mut out: Option<String> = None;
            while let Some(m) = re.captures_read_at(&mut locs, bytes, pos) {
                let (s, e) = (m.start(), m.end());
                let buf = out.get_or_insert_with(|| String::with_capacity(text.len() + (text.len() >> 2)));
                buf.push_str(&text[pos..s]);
                for p in parts {
                    match *p {
                        ReplPart::Lit(lit) => buf.push_str(lit),
                        ReplPart::FullMatch => buf.push_str(&text[s..e]),
                        ReplPart::Group(idx) => {
                            if idx >= 1 {
                                if let Some((cs, ce)) = locs.get(idx) {
                                    buf.push_str(&text[cs..ce]);
                                }
                            }
                        }
                    }
                }
                count += 1;
                last_full = Some((s, e));
                if e == s {
                    if e >= bytes.len() {
                        pos = bytes.len();
                        break;
                    }
                    buf.push(bytes[e] as char);
                    pos = e + 1;
                } else {
                    pos = e;
                }
                if !rx.flags.global {
                    break;
                }
            }
            if count == 0 {
                return (None, 0, None);
            }
            if let Some(ref mut buf) = out {
                if pos < text.len() {
                    buf.push_str(&text[pos..]);
                }
            }
            let info = last_full.and_then(|(s, e)| {
                let ncaps = re.captures_len();
                if ncaps > 1 {
                    let nc = ncaps - 1;
                    last_captures.set_len(nc);
                    for i in 0..nc {
                        set_capture_in_place(last_captures, i, locs.get(i + 1).map(|(cs, ce)| &text[cs..ce]));
                    }
                } else {
                    last_captures.clear();
                }
                let mut named = Vec::new();
                for (idx, name_opt) in rx.capture_names.iter().enumerate() {
                    if let Some(ref name) = name_opt {
                        named.push((
                            name.clone(),
                            locs.get(idx + 1).map(|(cs, ce)| text[cs..ce].to_owned()),
                        ));
                    }
                }
                if need_match_vars || !named.is_empty() {
                    let amp_vars = if need_match_vars {
                        Some((text[..s].to_owned(), text[s..e].to_owned(), text[e..].to_owned()))
                    } else {
                        None
                    };
                    Some(MatchInfo { amp_vars, named, offsets: None, lazy_span: None, preserve_match: rx.flags.preserve_match })
                } else {
                    None
                }
            });
            return (out, count, info);
        }
    }

    let mut pos = 0usize;
    let mut count = 0usize;
    let mut last_m: Option<crate::regex_engine::MatchResult> = None;
    let mut out: Option<String> = None;

    loop {
        let Some(m) = rx.find_from(text, pos) else {
            break;
        };
        let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
        buf.push_str(&text[pos..m.full_span.0]);
        let expanded = expand_subst_repl(repl, text, &m);
        buf.push_str(&expanded);
        count += 1;

        let end = m.full_span.1;
        let start = m.full_span.0;
        last_m = Some(m);

        if end == start {
            if end >= text.len() {
                pos = text.len();
                break;
            }
            let ch = text[end..].chars().next().unwrap();
            buf.push(ch);
            pos = end + ch.len_utf8();
        } else {
            pos = end;
        }
        if !rx.flags.global {
            break;
        }
    }
    if count == 0 {
        return (None, 0, None);
    }
    if let Some(ref mut buf) = out {
        if pos < text.len() {
            buf.push_str(&text[pos..]);
        }
    }
    let info = last_m.and_then(|m| {
        if !m.captures.is_empty() {
            let nc = m.captures.len();
            last_captures.set_len(nc);
            for (i, c) in m.captures.iter().enumerate() {
                set_capture_in_place(last_captures, i, c.map(|(cs, ce)| &text[cs..ce]));
            }
        } else {
            last_captures.clear();
        }
        if need_match_vars || !m.named.is_empty() {
            let amp_vars = if need_match_vars {
                Some((
                    text[..m.full_span.0].to_owned(),
                    text[m.full_span.0..m.full_span.1].to_owned(),
                    text[m.full_span.1..].to_owned(),
                ))
            } else {
                None
            };
            let offsets = if need_match_vars {
                Some(spans_to_char_offsets(text, m.full_span, &m.captures))
            } else {
                None
            };
            Some(MatchInfo { amp_vars, named: m.named, offsets, lazy_span: None, preserve_match: rx.flags.preserve_match })
        } else {
            None
        }
    });
    (out, count, info)
}

#[inline(always)]
pub fn fast_as_f64(v: Value) -> Option<f64> {
    if let Some(f) = v.as_float() {
        Some(f)
    } else if let Some(i) = v.as_inline_int() {
        Some(i as f64)
    } else {
        None
    }
}

#[inline(always)]
pub fn fast_num_to_val(n: f64) -> Value {
    if n.is_finite() && n.fract() == 0.0 && n >= INT48_MIN as f64 && n <= INT48_MAX as f64 {
        Value::from_i48_unchecked(n as i64)
    } else {
        Value::from_f64(n)
    }
}

pub fn fast_val_as_i48(v: Value, heap: &Heap) -> Option<i64> {
    if let Some(i) = v.as_inline_int() {
        return Some(i);
    }
    if v.is_undef() || v.is_false_singleton() {
        return Some(0);
    }
    if let Some((b, l)) = v.as_small_str() {
        if l == 0 {
            return None;
        }
        let mut idx = 0usize;
        let neg = if b[0] == b'-' {
            if l == 1 {
                return None;
            }
            idx = 1;
            true
        } else {
            false
        };
        let mut acc: i64 = 0;
        while idx < l {
            let d = b[idx].wrapping_sub(b'0');
            if d > 9 {
                return None;
            }
            acc = acc * 10 + d as i64;
            idx += 1;
        }
        return Some(if neg { -acc } else { acc });
    }
    let bytes = match v.as_heap().and_then(|id| heap.get(id)) {
        Some(HeapObj::Str(s)) => s.as_bytes(),
        _ => return None,
    };
    if bytes.is_empty() || bytes.len() > 14 {
        return None;
    }
    let (neg, digits) = if bytes[0] == b'-' {
        (true, &bytes[1..])
    } else {
        (false, bytes)
    };
    if digits.is_empty() {
        return None;
    }
    let mut acc: i64 = 0;
    for &b in digits {
        let d = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc * 10 + d as i64;
    }
    Some(if neg { -acc } else { acc })
}

#[inline]
pub fn write_val_fast(v: Value, heap: &Heap, out: &mut [u8]) -> Option<usize> {
    if let Some((b, l)) = v.as_small_str() {
        if l <= out.len() {
            out[..l].copy_from_slice(&b[..l]);
            return Some(l);
        }
        return None;
    }
    if let Some(i) = v.as_inline_int() {
        let mut tmp = [0u8; 20];
        let (neg, mut n): (bool, u64) = if i < 0 {
            (true, (-(i as i128)) as u64)
        } else {
            (false, i as u64)
        };
        let mut pos = 20;
        if n == 0 {
            pos -= 1;
            tmp[pos] = b'0';
        } else {
            while n > 0 {
                pos -= 1;
                tmp[pos] = b'0' + (n % 10) as u8;
                n /= 10;
            }
        }
        if neg {
            pos -= 1;
            tmp[pos] = b'-';
        }
        let len = 20 - pos;
        if len <= out.len() {
            out[..len].copy_from_slice(&tmp[pos..]);
            return Some(len);
        }
        return None;
    }
    if v.is_undef() || v.is_false_singleton() {
        return Some(0);
    }
    if let Some(id) = v.as_heap() {
        if let Some(HeapObj::Str(s)) = heap.get(id) {
            if s.len() <= out.len() {
                out[..s.len()].copy_from_slice(s.as_bytes());
                return Some(s.len());
            }
        }
    }
    None
}

#[inline(always)]
pub fn resolve_fast_pos_key(
    prev_op: Option<Op>,
    regs: &[Value],
    base: usize,
    target: Reg,
    tv: Value,
    text_len: usize,
    upvalues: &[GcId],
    scalar_ic4: &[(SymId, SymId, GcId); 4],
    heap: &Heap,
) -> Option<(PosKey, u64)> {
    let pkey = match prev_op {
        Some(Op::LoadCell { dst: pd, cell }) if pd == target => {
            let cid = regs[cell as usize].as_heap()?;
            PosKey::Cell(cid, heap.slot_gen(cid))
        }
        Some(Op::LoadUpval { dst: pd, idx }) if pd == target => {
            let &uid = upvalues.get(idx as usize)?;
            PosKey::Cell(uid, heap.slot_gen(uid))
        }
        Some(Op::LoadGlobal { dst: pd, sigil: GlobalSigil::Scalar, pkg, name }) if pd == target => {
            let cid = if scalar_ic4[0].0 == pkg && scalar_ic4[0].1 == name {
                scalar_ic4[0].2
            } else if scalar_ic4[1].0 == pkg && scalar_ic4[1].1 == name {
                scalar_ic4[1].2
            } else if scalar_ic4[2].0 == pkg && scalar_ic4[2].1 == name {
                scalar_ic4[2].2
            } else if scalar_ic4[3].0 == pkg && scalar_ic4[3].1 == name {
                scalar_ic4[3].2
            } else {
                return None;
            };
            PosKey::Cell(cid, heap.slot_gen(cid))
        }
        Some(Op::Move { dst: pd, src }) if pd == target => PosKey::Local(base + src as usize),
        Some(Op::Deref { .. }) | Some(Op::IndexGet { .. }) | Some(Op::HashGetConst { .. }) | Some(Op::ArrayGetImm { .. }) => return None,
        _ => PosKey::Local(base + target as usize),
    };
    let sig = if let Some(id) = tv.as_heap() {
        ((heap.slot_gen(id) as u64) << 32) ^ (id.0 as u64) ^ ((text_len as u64) << 48)
    } else {
        tv.0
    };
    Some((pkey, sig))
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
pub fn resolve_effective_call_ctx(
    ops: &[Op],
    ip: usize,
    dst: Reg,
    ctx: Context,
    caller_ctx: Context,
) -> Context {
    if ctx != Context::List || caller_ctx == Context::List {
        return ctx;
    }
    resolve_effective_call_ctx_slow(ops, ip, dst, ctx, caller_ctx)
}

#[inline(never)]
pub fn resolve_effective_call_ctx_slow(
    ops: &[Op],
    ip: usize,
    dst: Reg,
    ctx: Context,
    caller_ctx: Context,
) -> Context {
    let mut cur = ip;
    let mut hops = 0usize;
    while cur < ops.len() && hops < 32 {
        hops += 1;
        match ops[cur] {
            Op::Nop
            | Op::ClearReg { .. }
            | Op::ClearRegs { .. }
            | Op::ClearRegsKeepStr { .. }
            | Op::DrainDestroys
            | Op::PopLocalMark
            | Op::PopTry
            | Op::SetPackage { .. }
            | Op::SetWarnings { .. } => {
                cur += 1;
            }
            Op::Jump { target } => {
                cur = target as usize;
            }
            Op::Return { src, has_val: true, .. } => {
                if src == dst {
                    return caller_ctx;
                }
                break;
            }
            _ => break,
        }
    }
    ctx
}

fn parse_hash_line_directive(line: &str) -> Option<(String, usize)> {
    let rest = line.strip_prefix("#line ")?.trim();
    let mut parts = rest.splitn(2, char::is_whitespace);
    let num: usize = parts.next()?.parse().ok()?;
    let fname = parts.next()?.trim().trim_matches('"').trim_matches('\'');
    if fname.is_empty() {
        return None;
    }
    Some((fname.to_owned(), num))
}

fn sub_may_write_arg_lvalue(sub: &CompiledSub) -> bool {
    sub.ops.iter().any(|op| {
        matches!(
            op,
            Op::LoadArgsArray { .. }
                | Op::EvalString { .. }
                | Op::GotoSub { .. }
                | Op::LoadLvalueCtx { .. }
        )
    })
}

/// Decode a Perl source file's raw bytes, handling UTF-8 BOM, UTF-16BE/LE BOM,
/// BOM-less UTF-16BE/LE (per Perl 5 `S_utf16_textfilter` heuristic), and Latin-1 fallback.
pub fn decode_perl_source_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        let rest = &bytes[3..];
        return match std::str::from_utf8(rest) {
            Ok(s) => s.to_owned(),
            Err(_) => rest.iter().map(|&b| b as char).collect(),
        };
    }
    if bytes.starts_with(&[0xFE, 0xFF]) && bytes.len() >= 2 && bytes.len() % 2 == 0 {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFF, 0xFE]) && bytes.len() >= 2 && bytes.len() % 2 == 0 {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() >= 4
        && bytes.len() % 2 == 0
        && bytes[0] == 0
        && bytes[1] != 0
        && bytes[2] == 0
        && bytes[3] != 0
    {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() >= 4
        && bytes.len() % 2 == 0
        && bytes[0] != 0
        && bytes[1] == 0
        && bytes[2] != 0
        && bytes[3] == 0
    {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => bytes.iter().map(|&b| b as char).collect(),
    }
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn source_bytes_has_use_utf8(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i + 4 <= bytes.len() {
        if &bytes[i..i + 4] == b"utf8" {
            let before = bytes[..i].iter().rposition(|&b| !b.is_ascii_whitespace());
            if let Some(end) = before {
                if end >= 2 && &bytes[end - 2..=end] == b"use" {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn escape_nul_for_msg(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        if ch == '\0' {
            out.push_str("\\0");
        } else {
            out.push(ch);
        }
    }
    out
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn os_error_message(e: &std::io::Error) -> String {
    let s = e.to_string();
    s.split(" (os error").next().unwrap_or(&s).to_owned()
}

#[cold]
#[inline(never)]
fn unescape_tr_octal(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains('\\') {
        return std::borrow::Cow::Borrowed(s);
    }
    let bytes = s.as_bytes();
    let mut has_oct = false;
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\\' {
            if (b'0'..=b'7').contains(&bytes[i + 1]) {
                has_oct = true;
                break;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    if !has_oct {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            if let Some(&(_, next_ch)) = chars.peek() {
                if ('0'..='7').contains(&next_ch) {
                    let mut val = 0u32;
                    let mut digits = 0;
                    while digits < 3 {
                        if let Some(&(_, dch)) = chars.peek() {
                            if ('0'..='7').contains(&dch) {
                                let nv = (val << 3) | (dch as u32 - '0' as u32);
                                if nv <= 0xFF {
                                    val = nv;
                                    digits += 1;
                                    chars.next();
                                    continue;
                                }
                            }
                        }
                        break;
                    }
                    if let Some(c) = char::from_u32(val) {
                        if c == '-' || c == '\\' {
                            out.push('\\');
                        }
                        out.push(c);
                    }
                    continue;
                } else {
                    out.push('\\');
                    if let Some((_, nc)) = chars.next() {
                        out.push(nc);
                    }
                    continue;
                }
            }
        }
        let _ = idx;
        out.push(ch);
    }
    std::borrow::Cow::Owned(out)
}

