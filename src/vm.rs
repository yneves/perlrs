use std::io::Write;
use std::process::Command;
use std::rc::Rc;

use rustc_hash::{FxHashMap, FxHashSet};

use crate::ast::CaseMode;
use crate::builtins;
use crate::bytecode::{warn_flags, CompiledSub, Context, GlobalSigil, LeafOp, Op, Reg};
use crate::compiler::{BuiltinId, Compiler};
use crate::gc::{GcId, GlobObj, Heap, HeapObj, IoInner, IoObj, PerlHash};
use crate::intern::{Interner, SymId};
use crate::jit::{
    try_compile_float_for_loop, try_compile_float_while_loop, try_compile_for_loop, CompiledLoop,
};
use crate::lexer::apply_case_modes;
use crate::parser::Parser;
use crate::regex_engine::{apply_tr, CompiledRegex, RegexBackend, RegexCache, RegexFlags};
use crate::stdlib;
use crate::value::{perl_str_inc, Value, INT48_MAX, INT48_MIN};

#[inline(always)]
fn perl_mod_i64(a: i64, b: i64) -> i64 {
    let r = a.wrapping_rem(b);
    if r != 0 && ((r < 0) != (b < 0)) {
        r.wrapping_add(b)
    } else {
        r
    }
}

fn perl_raw_bytes(s: &str) -> Vec<u8> {
    if s.chars().all(|c| (c as u32) <= 0xFF) {
        s.chars().map(|c| c as u8).collect()
    } else {
        s.as_bytes().to_vec()
    }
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
struct CachedMethod {
    epoch: u64,
    entry: SubEntry,
    is_autoload: bool,
    owner_pkg: SymId,
    code_cid: GcId,
}

enum LocalUndo {
    GlobalScalar { pkg: SymId, name: SymId, old: Value },
    HashElem { id: GcId, key: String, old: Option<Value> },
    ArrayElem { id: GcId, idx: usize, old: Option<Value>, orig_len: usize },
}

struct CallFrame {
    func_id: u32,
    ip: usize,
    base_reg: usize,
    dst_reg: Option<Reg>, // destination register in caller frame
    call_ctx: Context,
    arg_base: usize,
    arg_orig_base: usize,
    arg_len: usize,
    args_id: Option<GcId>,
    upvalues: Vec<GcId>,
    local_undo_mark: usize,
    local_marks_len: usize,
    package: SymId,
    warnings_mask: u32,
    return_to_host: bool,
    eval_text: Option<String>,
    method_ctx: Option<(SymId, SymId, SymId)>,
    prev_list_written: bool,
}

struct TryFrame {
    frame_depth: usize,
    push_ip: usize,
    catch_ip: usize,
    dst_reg: Reg,
    local_undo_mark: usize,
    local_marks_len: usize,
    eval_ctx: Context,
    line: u32,
}

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
enum PosKey {
    Cell(GcId, u32),
    Local(usize),
    Elem(GcId, u32, u64),
}

#[derive(Default)]
struct PosTable {
    map: FxHashMap<PosKey, (usize, u64)>,
    last: Option<(PosKey, usize, u64)>,
}

impl PosTable {
    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.last.is_none() && self.map.is_empty()
    }

    #[inline(always)]
    fn get_copied(&self, key: &PosKey) -> Option<(usize, u64)> {
        if let Some((lk, lp, lsig)) = self.last {
            if lk == *key {
                return Some((lp, lsig));
            }
        }
        self.map.get(key).copied()
    }

    #[inline(always)]
    fn insert(&mut self, key: PosKey, val: (usize, u64)) {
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
    fn remove(&mut self, key: &PosKey) {
        if let Some((lk, _, _)) = self.last {
            if lk == *key {
                self.last = None;
            }
        }
        if !self.map.is_empty() {
            self.map.remove(key);
        }
    }

    #[inline]
    fn retain_alive(&mut self, limit: usize, heap: &Heap) {
        match self.last {
            Some((PosKey::Local(idx), _, _)) if idx >= limit => self.last = None,
            Some((PosKey::Cell(id, g), _, _)) | Some((PosKey::Elem(id, g, _), _, _))
                if !heap.is_alive_gen(id, g) =>
            {
                self.last = None;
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
struct CaptureSlot {
    valid: bool,
    small: Value,
    buf: String,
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

#[derive(Default)]
struct CaptureBuf {
    slots: Vec<CaptureSlot>,
    len: usize,
}

impl CaptureBuf {
    #[inline(always)]
    fn clear(&mut self) {
        self.len = 0;
    }

    #[inline(always)]
    fn set_len(&mut self, nc: usize) {
        if self.slots.len() < nc {
            self.slots.resize_with(nc, CaptureSlot::default);
        }
        self.len = nc;
    }

    #[inline(always)]
    fn set(&mut self, idx: usize, slice: Option<&str>) {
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
    fn load_val(&self, idx: usize, heap: &mut Heap) -> Value {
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

const MAX_CALL_DEPTH: usize = 2048;

#[inline(always)]
fn is_perl_ws(b: u8) -> bool {
    const MASK: u64 = (1u64 << b' ')
        | (1u64 << b'\t')
        | (1u64 << b'\n')
        | (1u64 << b'\r')
        | (1u64 << 0x0B)
        | (1u64 << 0x0C);
    b <= b' ' && ((MASK >> b) & 1) != 0
}

#[inline(always)]
fn decimal_len(n: usize) -> usize {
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
fn fmt_usize_into_vec(n: usize, out: &mut Vec<u8>) {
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
fn write_usize_at_ptr(n: usize, dst: *mut u8) -> usize {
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
fn write_i64_at_ptr(n: i64, dst: *mut u8) -> usize {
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
fn alloc_concat_const_str_i64(heap: &mut Heap, affix: &[u8], n: i64, is_suffix: bool) -> Value {
    let mut buf = heap.take_scratch_str();
    {
        let v = unsafe { buf.as_mut_vec() };
        if is_suffix {
            if n < 0 {
                v.push(b'-');
            }
            fmt_usize_into_vec(n.unsigned_abs() as usize, v);
            v.extend_from_slice(affix);
        } else {
            v.extend_from_slice(affix);
            if n < 0 {
                v.push(b'-');
            }
            fmt_usize_into_vec(n.unsigned_abs() as usize, v);
        }
    }
    Value::from_heap(heap.alloc(HeapObj::Str(buf)))
}

#[cold]
#[inline(never)]
fn heap_hash_inc_long_affix_i64(
    heap: &mut Heap,
    tid: GcId,
    affix: &[u8],
    n: i64,
    is_suffix: bool,
    delta: i64,
) -> Value {
    let plen = affix.len();
    let Some(HeapObj::Hash(m)) = heap.get_mut(tid) else {
        return Value::UNDEF;
    };
    let mut sbuf = std::mem::MaybeUninit::<[u8; 64]>::uninit();
    let ptr = sbuf.as_mut_ptr() as *mut u8;
    let total = unsafe {
        if is_suffix {
            let dl = write_i64_at_ptr(n, ptr);
            std::ptr::copy_nonoverlapping(affix.as_ptr(), ptr.add(dl), plen);
            dl + plen
        } else {
            std::ptr::copy_nonoverlapping(affix.as_ptr(), ptr, plen);
            let dl = write_i64_at_ptr(n, ptr.add(plen));
            plen + dl
        }
    };
    let k_str = unsafe {
        std::str::from_utf8_unchecked(std::slice::from_raw_parts(ptr, total))
    };
    m.try_inc_long_str(k_str, delta)
}

#[inline(never)]
fn heap_hash_inc_affix_le15(
    heap: &mut Heap,
    id: GcId,
    affix: &[u8],
    n: i64,
    is_suffix: bool,
    delta: i64,
) -> Value {
    let Some(m) = heap.resolve_hash_mut(id) else {
        return Value::UNDEF;
    };
    let plen = affix.len();
    if !is_suffix && plen <= 11 && (0..10000).contains(&n) {
        let mut mk = [0u64; 2];
        unsafe {
            let p = mk.as_mut_ptr() as *mut u8;
            crate::gc::copy_short_bytes_le24(affix.as_ptr(), p.add(1), plen);
            let dl = write_usize_at_ptr(n as usize, p.add(1 + plen));
            *p = (plen + dl + 1) as u8;
        }
        return m.try_inc_med_key(mk, delta);
    }
    let mut buf = std::mem::MaybeUninit::<[u8; 40]>::uninit();
    let ptr = buf.as_mut_ptr() as *mut u8;
    let total = unsafe {
        if is_suffix {
            let dl = write_i64_at_ptr(n, ptr.add(1));
            crate::gc::copy_short_bytes_le24(affix.as_ptr(), ptr.add(1 + dl), plen);
            dl + plen
        } else {
            crate::gc::copy_short_bytes_le24(affix.as_ptr(), ptr.add(1), plen);
            let dl = write_i64_at_ptr(n, ptr.add(1 + plen));
            plen + dl
        }
    };
    if total <= 15 {
        let mut mk = [0u64; 2];
        unsafe {
            let p = mk.as_mut_ptr() as *mut u8;
            *p = (total + 1) as u8;
            std::ptr::copy_nonoverlapping(ptr.add(1), p.add(1), total);
        }
        m.try_inc_med_key(mk, delta)
    } else {
        let k_str = unsafe {
            std::str::from_utf8_unchecked(std::slice::from_raw_parts(ptr.add(1), total))
        };
        m.try_inc_long_str(k_str, delta)
    }
}

#[inline(never)]
fn heap_hash_inc_affix_gt15(
    heap: &mut Heap,
    id: GcId,
    affix: &[u8],
    n: i64,
    is_suffix: bool,
    delta: i64,
) -> Value {
    let plen = affix.len();
    if plen > 43 {
        return Value::UNDEF;
    }
    if plen > 24 {
        let Some(tid) = heap.resolve_hash_id(id) else {
            return Value::UNDEF;
        };
        return heap_hash_inc_long_affix_i64(heap, tid, affix, n, is_suffix, delta);
    }
    let Some(m) = heap.resolve_hash_mut(id) else {
        return Value::UNDEF;
    };
    let mut sbuf = std::mem::MaybeUninit::<[u8; 48]>::uninit();
    let ptr = sbuf.as_mut_ptr() as *mut u8;
    let total = unsafe {
        if is_suffix {
            let dl = write_i64_at_ptr(n, ptr);
            crate::gc::copy_short_bytes_le24(affix.as_ptr(), ptr.add(dl), plen);
            dl + plen
        } else {
            crate::gc::copy_short_bytes_le24(affix.as_ptr(), ptr, plen);
            let dl = write_i64_at_ptr(n, ptr.add(plen));
            plen + dl
        }
    };
    let k_str = unsafe {
        std::str::from_utf8_unchecked(std::slice::from_raw_parts(ptr, total))
    };
    m.try_inc_long_str(k_str, delta)
}

#[inline(never)]
fn heap_hash_inc_concat2(
    heap: &mut Heap,
    id: GcId,
    va: Value,
    sep: &[u8],
    vb: Value,
    delta: i64,
) -> Value {
    let mut buf = [0u8; 64];
    let ptr = buf.as_mut_ptr();
    let slice = &mut buf[..];
    let Some(la) = write_val_fast(va, heap, slice) else {
        return Value::UNDEF;
    };
    let slen = sep.len();
    if la + slen > 64 {
        return Value::UNDEF;
    }
    if slen > 0 {
        unsafe {
            if slen <= 24 {
                crate::gc::copy_short_bytes_le24(sep.as_ptr(), ptr.add(la), slen);
            } else {
                std::ptr::copy_nonoverlapping(sep.as_ptr(), ptr.add(la), slen);
            }
        }
    }
    let Some(lb) = write_val_fast(vb, heap, &mut slice[la + slen..]) else {
        return Value::UNDEF;
    };
    let total = la + slen + lb;
    let Some(m) = heap.resolve_hash_mut(id) else {
        return Value::UNDEF;
    };
    if total <= 6 {
        let kv = unsafe { Value::from_small_bytes_unchecked(&slice[..total]) };
        m.try_inc_small_key(kv, delta)
    } else if total <= 15 {
        let mut mk = [0u64; 2];
        unsafe {
            let p = mk.as_mut_ptr() as *mut u8;
            *p = (total + 1) as u8;
            std::ptr::copy_nonoverlapping(ptr, p.add(1), total);
        }
        m.try_inc_med_key(mk, delta)
    } else {
        let k_str = unsafe { std::str::from_utf8_unchecked(&slice[..total]) };
        m.try_inc_long_str(k_str, delta)
    }
}

#[inline(always)]
fn fmt_prefix_num_sstr(prefix: &[u8], n: usize) -> Option<Value> {
    const D2: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
    let plen = prefix.len();
    let dlen = if n < 10 {
        1
    } else if n < 100 {
        2
    } else if n < 1000 {
        3
    } else if n < 10000 {
        4
    } else {
        decimal_len(n)
    };
    let total = plen + dlen;
    if total > 6 {
        return None;
    }
    let mut raw = [0u8; 8];
    unsafe {
        crate::gc::copy_short_bytes_le24(prefix.as_ptr(), raw.as_mut_ptr(), plen);
        let dst = raw.as_mut_ptr().add(plen);
        match dlen {
            1 => *dst = b'0' + n as u8,
            2 => std::ptr::copy_nonoverlapping(D2.as_ptr().add(n * 2), dst, 2),
            3 => {
                *dst = b'0' + (n / 100) as u8;
                std::ptr::copy_nonoverlapping(D2.as_ptr().add((n % 100) * 2), dst.add(1), 2);
            }
            4 => {
                let hi = (n / 100) * 2;
                let lo = (n % 100) * 2;
                std::ptr::copy_nonoverlapping(D2.as_ptr().add(hi), dst, 2);
                std::ptr::copy_nonoverlapping(D2.as_ptr().add(lo), dst.add(2), 2);
            }
            5 => {
                let hi = n / 10000;
                let rem = n - hi * 10000;
                *dst = b'0' + hi as u8;
                std::ptr::copy_nonoverlapping(D2.as_ptr().add((rem / 100) * 2), dst.add(1), 2);
                std::ptr::copy_nonoverlapping(D2.as_ptr().add((rem % 100) * 2), dst.add(3), 2);
            }
            _ => {
                let hi2 = n / 10000;
                let rem = n - hi2 * 10000;
                std::ptr::copy_nonoverlapping(D2.as_ptr().add(hi2 * 2), dst, 2);
                std::ptr::copy_nonoverlapping(D2.as_ptr().add((rem / 100) * 2), dst.add(2), 2);
                std::ptr::copy_nonoverlapping(D2.as_ptr().add((rem % 100) * 2), dst.add(4), 2);
            }
        }
    }
    let tb = ((crate::value::TAG_SSTR_TOP_BASE as u16) + (total as u16)).to_le_bytes();
    raw[6] = tb[0];
    raw[7] = tb[1];
    Some(Value(u64::from_le_bytes(raw)))
}

#[cold]
#[inline(never)]
fn exec_mul_bigint_inplace(regs: &mut [Value], dst: Reg, p: i64, heap: &mut Heap) {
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
fn exec_add_imm_bigint_inplace(regs: &mut [Value], dst: Reg, va: Value, imm: i16, heap: &mut Heap) -> bool {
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
fn exec_bitand_bigint(regs: &mut [Value], dst: Reg, va: Value, vb: Value, heap: &mut Heap) -> bool {
    let ia = va.as_inline_int().or_else(|| match va.as_heap().and_then(|id| heap.get(id)) {
        Some(HeapObj::BigInt(bi)) => Some(*bi as i64),
        _ => None,
    });
    let ib = vb.as_inline_int().or_else(|| match vb.as_heap().and_then(|id| heap.get(id)) {
        Some(HeapObj::BigInt(bi)) => Some(*bi as i64),
        _ => None,
    });
    if let (Some(ia), Some(ib)) = (ia, ib) {
        let r = ia & ib;
        if (INT48_MIN..=INT48_MAX).contains(&r) {
            let slot = &mut regs[dst as usize];
            let old = *slot;
            *slot = Value::from_i48_unchecked(r);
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
fn compile_and_cache_jit_loop<'a>(
    jit_loops: &'a mut FxHashMap<(usize, usize), Option<CompiledLoop>>,
    fid: usize,
    back_ip: usize,
    ops: &[Op],
    loop_target: usize,
    const_vals: &[Value],
) -> Option<&'a CompiledLoop> {
    let can_jit = ops[loop_target..back_ip].iter().all(|o| match o {
        Op::Add { .. }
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
        try_compile_for_loop(ops, loop_target, back_ip)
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
fn compile_and_cache_float_jit_loop<'a>(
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

pub struct Vm {
    pub heap: Heap,
    pub interner: Interner,
    pub subs: Vec<CompiledSub>,
    stashes: FxHashMap<(SymId, SymId), GcId>,
    stash_hashes: FxHashMap<GcId, SymId>,
    sig_hash_id: GcId,
    a_cell: GcId,
    b_cell: GcId,
    irs_cell: GcId,
    underscore_cell: GcId,
    lineno_cell: GcId,
    eval_err_cell: GcId,
    ascii_str_cache: Option<(GcId, u32, usize)>,
    scalar_ic4: [(SymId, SymId, GcId); 4],
    scalar_ic4_next: usize,
    container_ic4: [(GlobalSigil, SymId, SymId, GcId); 4],
    container_ic4_next: usize,
    native_entries: Vec<SubEntry>,
    method_ic: FxHashMap<(SymId, SymId), CachedMethod>,
    method_ic16: [(SymId, SymId, u32, SymId, GcId); 16],
    method_ic16_epoch: u64,
    bytes_capture_locs: Option<(usize, regex::bytes::CaptureLocations)>,
    sub_ic16: [(SymId, SymId, GcId); 16],
    sub_ic16_epoch: u64,
    upval_vec_pool: Vec<Vec<GcId>>,
    utf8_sym: SymId,
    re_sym: SymId,
    utf8_loaded: bool,
    re_loaded: bool,
    universal_loaded: bool,
    exec_name_loaded: bool,
    perl_ver_loaded: bool,
    isa_epoch: u64,
    cached_split_arr: Option<GcId>,
    disable_jit: bool,
    inc_loaded: FxHashMap<String, Value>,
    pub regex_cache: RegexCache,
    pub regs: Vec<Value>,
    arg_stack: Vec<Value>,
    jit_loops: FxHashMap<(usize, usize), Option<CompiledLoop>>,
    jit_rejected: Vec<Vec<u64>>,
    uses_match_vars: bool,
    env_loaded: bool,
    frames: Vec<CallFrame>,
    try_stack: Vec<TryFrame>,
    local_undo: Vec<LocalUndo>,
    local_marks: Vec<usize>,
    pub list_buf: Vec<Value>,
    pub list_written: bool,
    case_buf: Vec<(Option<CaseMode>, String)>,
    pub each_iters: FxHashMap<u32, usize>,
    last_captures: CaptureBuf,
    last_prematch: String,
    last_postmatch: String,
    last_match: String,
    pub last_match_pos: usize,
    pos_map: PosTable,
    end_ids: Vec<u32>,
    data_io: Option<GcId>,
    pub selected_fh: Option<GcId>,
    pub capture_stdout: Option<Vec<u8>>,
    pub capture_stderr: Option<Vec<u8>>,
    pub max_output_bytes: Option<usize>,
    pub rng_state: u64,
    pub requested_exit: Option<i32>,
    pub tap_count: usize,
    pub tap_planned: Option<usize>,
    destroy_depth: u32,
    argv_io: Option<GcId>,
    argv_files: Vec<String>,
    argv_idx: usize,
    pub inplace_ext: Option<String>,
    current_inplace_out: Option<GcId>,
    current_pkg: SymId,
    pub overloads: FxHashMap<(SymId, String), Value>,
    pub tied_scalars: FxHashMap<GcId, Value>,
    pub tied_arrays: FxHashMap<GcId, Value>,
    pub tied_hashes: FxHashMap<GcId, Value>,
    pub tied_handles: FxHashMap<GcId, Value>,
    pub mro_c3_pkgs: FxHashSet<SymId>,
    pub is_forked_child: bool,
    pub regex_scalars: FxHashMap<GcId, Value>,
    pub formats: FxHashMap<(SymId, SymId), Value>,
    pub dbm_stores: FxHashMap<GcId, crate::perlfunc_ext::DbmFile>,
    pub dbm_iter_keys: FxHashMap<GcId, (Vec<String>, usize)>,
    dbm_registered: bool,
    const_subs: FxHashSet<(SymId, SymId)>,
    eval_seq: u64,
    has_sig_handlers: bool,
    pending_die_obj: Option<Value>,
    next_method_sym: SymId,
    maybe_next_method_sym: SymId,
    isa_array_ids: FxHashSet<GcId>,
    isa_array_mask: u64,
    deleted_array_slots: FxHashMap<GcId, FxHashSet<usize>>,
    pub readonly_ids: FxHashSet<GcId>,
}

impl Default for Vm {
    fn default() -> Self {
        Self::new()
    }
}

impl Vm {
    pub fn new() -> Self {
        let mut vm = Self {
            heap: Heap::new(),
            interner: Interner::new(),
            subs: Vec::new(),
            stashes: FxHashMap::with_capacity_and_hasher(8, Default::default()),
            stash_hashes: FxHashMap::default(),
            sig_hash_id: GcId(u32::MAX),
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
            sub_ic16: [(SymId::EMPTY, SymId::EMPTY, GcId(0)); 16],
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
            cached_split_arr: None,
            disable_jit: std::env::var_os("PERLRS_NO_JIT").is_some(),
            inc_loaded: FxHashMap::default(),
            regex_cache: RegexCache::default(),
            regs: Vec::with_capacity(16),
            arg_stack: Vec::with_capacity(8),
            jit_loops: FxHashMap::default(),
            jit_rejected: Vec::new(),
            uses_match_vars: false,
            env_loaded: false,
            frames: Vec::with_capacity(8),
            try_stack: Vec::new(),
            local_undo: Vec::new(),
            local_marks: Vec::new(),
            list_buf: Vec::new(),
            list_written: false,
            case_buf: Vec::new(),
            each_iters: FxHashMap::default(),
            last_captures: CaptureBuf::default(),
            last_prematch: String::new(),
            last_postmatch: String::new(),
            last_match: String::new(),
            last_match_pos: 0,
            pos_map: PosTable::default(),
            end_ids: Vec::new(),
            data_io: None,
            selected_fh: None,
            capture_stdout: None,
            capture_stderr: None,
            max_output_bytes: None,
            rng_state: 0x9E37_79B9_7F4A_7C15,
            requested_exit: None,
            tap_count: 0,
            tap_planned: None,
            destroy_depth: 0,
            argv_io: None,
            argv_files: Vec::new(),
            argv_idx: 0,
            inplace_ext: None,
            current_inplace_out: None,
            current_pkg: SymId::MAIN,
            overloads: FxHashMap::default(),
            tied_scalars: FxHashMap::default(),
            tied_arrays: FxHashMap::default(),
            tied_hashes: FxHashMap::default(),
            tied_handles: FxHashMap::default(),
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
            readonly_ids: FxHashSet::default(),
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
        let acc_sym = self.interner.intern("^A");
        self.set_global_scalar(SymId::MAIN, acc_sym, empty_err);
        self.next_method_sym = self.interner.intern("next::method");
        self.maybe_next_method_sym = self.interner.intern("maybe::next::method");
        self.utf8_sym = self.interner.intern("utf8");
        self.re_sym = self.interner.intern("re");

        // Core Internals::SvREADONLY
        let int_pkg = self.interner.intern("Internals");
        let sv_ro = self.interner.intern("SvREADONLY");
        self.register_native_sub(int_pkg, sv_ro, |vm, args, _ctx| {
            let Some(&target) = args.first() else {
                return Ok(Value::FALSE);
            };
            let id_opt = target.as_ref_target(&vm.heap).or_else(|| target.as_heap());
            if let Some(id) = id_opt {
                if let Some(&flag) = args.get(1) {
                    if flag.is_truthy(&vm.heap) {
                        vm.readonly_ids.insert(id);
                    } else {
                        vm.readonly_ids.remove(&id);
                    }
                }
                return Ok(if vm.readonly_ids.contains(&id) { Value::ONE } else { Value::FALSE });
            }
            Ok(Value::FALSE)
        });

        let ls = Value::from_small_str(" ").unwrap();
        self.set_global_scalar(SymId::MAIN, SymId::LIST_SEP, ls);

        let osname = match std::env::consts::OS {
            "macos" => "darwin",
            "windows" => "MSWin32",
            other => other,
        };
        if let Some(os) = Value::from_small_str(osname) {
            self.set_global_scalar(SymId::MAIN, SymId::OSNAME, os);
        } else {
            let os = self.heap.alloc_str_slice(osname);
            self.set_global_scalar(SymId::MAIN, SymId::OSNAME, os);
            self.heap.release(os);
        }

        let pid = Value::from_i48_unchecked(crate::platform::process_id());
        self.set_global_scalar(SymId::MAIN, SymId::PID, pid);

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
                self.heap.cell_set(cid, Value::UNDEF);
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

    pub fn run_source(&mut self, source: &str, file_name: &str) -> VmResult<Value> {
        let mut res = self.run_source_in_file(source, file_name, SymId::MAIN);
        if let Err(ref e) = res {
            if e.starts_with("\x00EXIT:") {
                res = Ok(Value::from_i48_unchecked(self.requested_exit.unwrap_or(0) as i64));
            }
        }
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
            for eid in ends.into_iter().rev() {
                let _ = self.exec_func(eid, Vec::new(), Vec::new(), Context::Void);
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
        if let Ok(v) = res {
            if v.is_heap() {
                self.heap.release(v);
            }
        }
        if let Some(obj) = self.pending_die_obj.take() {
            self.heap.release(obj);
        }
        let res = res.map(|_| Value::UNDEF);
        self.run_global_destruct();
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
    pub fn check_syntax(&mut self, source: &str, file_name: &str, warnings: bool) -> Result<(), String> {
        let warn_on = warnings
            || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        let compiled = {
            let prog = Parser::parse_source(source)?;
            let compiler = Compiler::new(&mut self.interner, file_name);
            compiler.compile_program_with_warnings(&prog, SymId::MAIN, warn_on)?
        };
        for w in &compiled.compile_warnings {
            let _ = self.write_stderr(w.as_bytes());
        }
        let offset = self.subs.len() as u32;
        for mut sub in compiled.subs {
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
            self.subs.push(sub);
        }
        for (sub_id, str_idx) in compiled.utf8_const_strs {
            let fidx = (sub_id + offset) as usize;
            let s = self.subs[fidx].const_strs[str_idx as usize].clone();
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
        for (spkg, sname, fid) in compiled.named_subs {
            self.set_perl_sub(spkg, sname, fid + offset);
        }
        if let Some(data) = compiled.data_section {
            let io_id = self.heap.alloc(HeapObj::Io(Box::new(IoObj::from_in_memory_read(data.into_bytes()))));
            self.data_io = Some(io_id);
            self.set_glob_io(SymId::MAIN, SymId::DATA, io_id);
        }
        if !compiled.begin_ids.is_empty() {
            self.set_global_phase("START");
            for bid in compiled.begin_ids {
                self.exec_func(bid + offset, Vec::new(), Vec::new(), Context::Void)?;
            }
        }
        Ok(())
    }

    pub fn run_source_in_file(&mut self, source: &str, file_name: &str, pkg: SymId) -> VmResult<Value> {
        let warn_on = self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        let compiled = {
            let prog = Parser::parse_source(source)?;
            let compiler = Compiler::new(&mut self.interner, file_name);
            compiler.compile_program_with_warnings(&prog, pkg, warn_on)?
        };
        for w in &compiled.compile_warnings {
            let _ = self.write_stderr(w.as_bytes());
        }

        let offset = self.subs.len() as u32;
        self.subs.reserve(compiled.subs.len());
        // Install named subs, propagate PL_sawampersand, build CoW const_str_vals & detect leaf methods
        for mut sub in compiled.subs {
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
                    self.heap.retain_id(id); // pinned for VM lifetime (CoW safety on rc == 1)
                    Value::from_heap(id)
                };
                sub.const_str_vals.push(v);
            }
            sub.detect_leaf_method();
            self.subs.push(sub);
        }
        for (sub_id, str_idx) in compiled.utf8_const_strs {
            let fidx = (sub_id + offset) as usize;
            let s = self.subs[fidx].const_strs[str_idx as usize].clone();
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

        // Install named subs
        for (spkg, sname, fid) in compiled.named_subs {
            self.set_perl_sub(spkg, sname, fid + offset);
        }
        for eid in compiled.end_ids {
            self.end_ids.push(eid + offset);
        }
        if let Some(data) = compiled.data_section {
            let io_id = self.heap.alloc(HeapObj::Io(Box::new(IoObj::from_in_memory_read(data.into_bytes()))));
            self.data_io = Some(io_id);
            self.set_glob_io(SymId::MAIN, SymId::DATA, io_id);
        }

        // Run BEGIN (START) in FIFO, CHECK in LIFO, INIT in FIFO, then main (RUN)
        if !compiled.begin_ids.is_empty() {
            self.set_global_phase("START");
            for bid in compiled.begin_ids {
                self.exec_func(bid + offset, Vec::new(), Vec::new(), Context::Void)?;
            }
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
        self.set_global_phase("RUN");

        let res = self.exec_func(compiled.main_id + offset, Vec::new(), Vec::new(), Context::Scalar);
        if let Err(ref e) = res {
            if e.starts_with("\x00EXIT:") && self.frames.is_empty() {
                return Ok(Value::from_i48_unchecked(self.requested_exit.unwrap_or(0) as i64));
            }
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
        let mut extra_subs = Vec::new();
        for (&(spkg, sname), &gid) in &self.stashes {
            if matches!(self.heap.get(gid), Some(HeapObj::Glob(g)) if g.code.is_some()) {
                let s = self.interner.resolve(sname);
                if spkg == pkg || spkg == SymId::MAIN {
                    extra_subs.push(s.to_owned());
                }
                let p = self.interner.resolve(spkg);
                extra_subs.push(format!("{}::{}", p, s));
            }
        }
        self.eval_seq += 1;
        let eval_name = format!("(eval {})", self.eval_seq);
        let compiled = {
            let prog = Parser::parse_source_with_subs(code, &extra_subs)?;
            let compiler = Compiler::new(&mut self.interner, &eval_name);
            compiler.compile_eval_program_with_env(&prog, pkg, eval_env)?
        };
        for w in &compiled.compile_warnings {
            let _ = self.write_stderr(w.as_bytes());
        }
        let offset = self.subs.len() as u32;
        self.subs.reserve(compiled.subs.len());
        // Install named subs, propagate PL_sawampersand, build CoW const_str_vals & detect leaf methods
        for mut sub in compiled.subs {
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
                    self.heap.retain_id(id); // pinned for VM lifetime (CoW safety on rc == 1)
                    Value::from_heap(id)
                };
                sub.const_str_vals.push(v);
            }
            sub.detect_leaf_method();
            self.subs.push(sub);
        }
        for (sub_id, str_idx) in compiled.utf8_const_strs {
            let fidx = (sub_id + offset) as usize;
            let s = self.subs[fidx].const_strs[str_idx as usize].clone();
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
        for (spkg, sname, fid) in compiled.named_subs {
            self.set_perl_sub(spkg, sname, fid + offset);
        }
        for eid in compiled.end_ids {
            self.end_ids.push(eid + offset);
        }
        for bid in compiled.begin_ids {
            self.exec_func(bid + offset, Vec::new(), Vec::new(), Context::Void)?;
        }
        Ok(compiled.main_id + offset)
    }

    // =========================================================================
    // Stash & Symbol Table Helpers
    // =========================================================================

    fn get_or_create_glob(&mut self, pkg: SymId, name: SymId) -> GcId {
        if let Some(&gid) = self.stashes.get(&(pkg, name)) {
            return gid;
        }
        let gid = self.heap.alloc(HeapObj::Glob(GlobObj {
            package: pkg,
            name,
            ..Default::default()
        }));
        self.stashes.insert((pkg, name), gid);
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
        let cid = self.heap.alloc_cell(Value::UNDEF);
        if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
            g.scalar = Some(cid);
        }
        cid
    }

    pub fn bump_isa_epoch(&mut self) {
        self.isa_epoch += 1;
    }

    pub fn get_global_scalar(&self, pkg: SymId, name: SymId) -> Value {
        let Some(&gid) = self.stashes.get(&(pkg, name)) else {
            return Value::UNDEF;
        };
        let Some(HeapObj::Glob(g)) = self.heap.get(gid) else {
            return Value::UNDEF;
        };
        let Some(cell_id) = g.scalar else {
            return Value::UNDEF;
        };
        self.heap.cell_get(cell_id)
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
    }

    pub fn get_global_array(&mut self, pkg: SymId, name: SymId) -> GcId {
        let gid = self.get_or_create_glob(pkg, name);
        if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
            if let Some(aid) = g.array {
                if name == SymId::ISA {
                    self.isa_array_ids.insert(aid);
                    self.isa_array_mask |= 1u64 << (aid.0 & 63);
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
            self.stash_hashes.insert(hid, pkg);
            self.sync_stash_hash(pkg, hid);
        }
        if pkg == SymId::MAIN && name == SymId::SIG {
            self.sig_hash_id = hid;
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
        hid
    }

    fn sync_stash_hash(&mut self, pkg: SymId, hid: GcId) {
        let mut entries: Vec<(String, Value)> = Vec::new();
        let raw: Vec<(SymId, GcId)> = self
            .stashes
            .iter()
            .filter(|(&(spkg, sname), _)| spkg == pkg && sname != SymId::EMPTY)
            .map(|(&(_, sname), &sgid)| (sname, sgid))
            .collect();
        for (sname, sgid) in raw {
            let key = self.interner.resolve(sname).to_owned();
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

    fn sync_sig_entry(&mut self, sig_name: &str, val: Value) {
        let Some(sig_num) = crate::platform::sig_name_to_num(sig_name) else {
            return;
        };
        if !val.is_defined(&self.heap) {
            let _ = crate::platform::os_install_sig_handler(sig_num, false, true);
            return;
        }
        let is_closure = val
            .as_heap()
            .and_then(|id| self.heap.get(id))
            .map(|o| matches!(o, HeapObj::Closure { .. }))
            .unwrap_or(false);
        if is_closure {
            self.has_sig_handlers = true;
            let _ = crate::platform::os_install_sig_handler(sig_num, false, false);
        } else {
            let s = val.to_perl_string(&self.heap, &self.interner);
            if s == "IGNORE" {
                let _ = crate::platform::os_install_sig_handler(sig_num, true, false);
            } else if s == "DEFAULT" {
                let _ = crate::platform::os_install_sig_handler(sig_num, false, true);
            } else {
                self.has_sig_handlers = true;
                let _ = crate::platform::os_install_sig_handler(sig_num, false, false);
            }
        }
    }

    fn dispatch_pending_signals(&mut self) -> VmResult<()> {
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

    pub fn get_std_io(&self, name: SymId) -> Option<GcId> {
        let &gid = self.stashes.get(&(SymId::MAIN, name))?;
        match self.heap.get(gid)? {
            HeapObj::Glob(g) => g.io,
            _ => None,
        }
    }

    pub fn set_perl_sub(&mut self, pkg: SymId, name: SymId, func_id: u32) {
        if self.subs.get(func_id as usize).map(|s| s.is_const_sub).unwrap_or(false) {
            self.const_subs.insert((pkg, name));
        } else {
            self.const_subs.remove(&(pkg, name));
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

    pub fn register_native_sub(&mut self, pkg: SymId, name: SymId, f: NativeFn) {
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
        if let Some(old) = self.tied_scalars.insert(cell_id, obj) {
            self.heap.release(old);
        }
    }

    pub fn remove_tied_scalar(&mut self, cell_id: GcId) {
        if let Some(old) = self.tied_scalars.remove(&cell_id) {
            self.heap.release(old);
        }
    }

    pub fn get_tied_scalar(&self, cell_id: GcId) -> Option<Value> {
        self.tied_scalars.get(&cell_id).copied()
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

    fn is_overloaded(&mut self, v: Value) -> bool {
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

    fn call_unary_overload(&mut self, v: Value, op: &str) -> Option<VmResult<Value>> {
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

    pub(crate) fn overload_to_perl_string(&mut self, v: Value) -> VmResult<String> {
        if let Some(res) = self.call_unary_overload(v, "\"\"") {
            let rv = res?;
            let s = rv.to_perl_string(&self.heap, &self.interner).into_owned();
            self.heap.release(rv);
            return Ok(s);
        }
        Ok(v.to_perl_string(&self.heap, &self.interner).into_owned())
    }

    fn overload_to_f64(&mut self, v: Value) -> VmResult<f64> {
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

    fn read_cell_maybe_tied(&mut self, cid: GcId) -> VmResult<Value> {
        if let Some(&tie_obj) = self.tied_scalars.get(&cid) {
            let fetch_sym = self.interner.intern("FETCH");
            let pkg = tie_obj.as_blessable_or_target(&self.heap).and_then(|id| self.heap.blessed(id));
            if let Some(p) = pkg {
                let mro = self.linear_isa(p);
                if let Some(mval) = mro.iter().find_map(|&c| self.find_sub_in_pkg(c, fetch_sym)) {
                    self.heap.retain(tie_obj);
                    return self.call_value(mval, vec![tie_obj], Context::Scalar);
                }
            }
            return Ok(Value::UNDEF);
        }
        let v = self.heap.cell_get(cid);
        self.heap.retain(v);
        Ok(v)
    }

    fn write_cell_maybe_tied(&mut self, cid: GcId, val: Value) -> VmResult<()> {
        if let Some(&tie_obj) = self.tied_scalars.get(&cid) {
            let store_sym = self.interner.intern("STORE");
            let pkg = tie_obj.as_blessable_or_target(&self.heap).and_then(|id| self.heap.blessed(id));
            if let Some(p) = pkg {
                let mro = self.linear_isa(p);
                if let Some(mval) = mro.iter().find_map(|&c| self.find_sub_in_pkg(c, store_sym)) {
                    self.heap.retain(tie_obj);
                    self.heap.retain(val);
                    let r = self.call_value(mval, vec![tie_obj, val], Context::Void)?;
                    self.heap.release(r);
                    return Ok(());
                }
            }
            return Ok(());
        }
        self.heap.cell_set(cid, val);
        Ok(())
    }

    fn deref_lvalue_elem(&self, v: Value) -> Value {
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
    fn invoke_native_sub(&mut self, f: NativeFn, args: &[Value], ctx: Context) -> VmResult<Value> {
        if crate::stdlib::native_wants_lvalue(f) {
            return f(self, args.to_vec(), ctx);
        }
        let has_lv = args.iter().any(|v| {
            v.as_heap()
                .and_then(|id| self.heap.get(id))
                .is_some_and(|o| matches!(o, HeapObj::LvalueElem { .. }))
        });
        if !has_lv {
            return f(self, args.to_vec(), ctx);
        }
        let resolved: Vec<Value> = args.iter().map(|&v| self.deref_lvalue_elem(v)).collect();
        f(self, resolved, ctx)
    }

    fn write_lvalue_elem(&mut self, lv_id: GcId, val: Value) -> bool {
        let (container, key, is_hash) = match self.heap.get(lv_id) {
            Some(HeapObj::LvalueElem { container, key, is_hash }) => (*container, *key, *is_hash),
            _ => return false,
        };
        if is_hash {
            let ks = key.to_perl_string(&self.heap, &self.interner).into_owned();
            self.heap.retain(val);
            let old = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(container) {
                m.insert(ks, val)
            } else {
                self.heap.release(val);
                None
            };
            if let Some(ov) = old {
                self.heap.release(ov);
            }
        } else {
            let mut idx = key.to_i64(&self.heap);
            self.heap.retain(val);
            let old = if let Some(HeapObj::Array(arr)) = self.heap.get_mut(container) {
                if idx < 0 { idx += arr.len() as i64; }
                if idx >= 0 {
                    let u = idx as usize;
                    if u >= arr.len() { arr.resize(u + 1, Value::UNDEF); }
                    let prev = arr[u];
                    arr[u] = val;
                    Some(prev)
                } else {
                    self.heap.release(val);
                    None
                }
            } else {
                self.heap.release(val);
                None
            };
            if let Some(ov) = old {
                self.heap.release(ov);
            }
        }
        true
    }

    fn resolve_symbolic_scalar_cell(&mut self, name_str: &str) -> GcId {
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
        self.heap.retain(code);
        let old = if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
            g.code.replace(code)
        } else {
            None
        };
        if let Some(o) = old {
            self.heap.release(o);
        }
        self.isa_epoch += 1;
    }

    pub fn find_sub_in_pkg(&self, pkg: SymId, name: SymId) -> Option<Value> {
        let &gid = self.stashes.get(&(pkg, name))?;
        match self.heap.get(gid)? {
            HeapObj::Glob(g) => g.code,
            _ => None,
        }
    }

    pub fn has_inc(&self, key: &str) -> bool {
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

    pub fn current_args_array(&mut self) -> GcId {
        let Some(fidx) = self.frames.len().checked_sub(1) else {
            return GcId(0);
        };
        if let Some(id) = self.frames[fidx].args_id {
            return id;
        }
        let ab = self.frames[fidx].arg_base;
        let al = self.frames[fidx].arg_len;
        let items: Vec<Value> = self.arg_stack[ab..ab + al].to_vec();
        for &v in &items {
            self.heap.retain(v);
        }
        let aid = self.heap.alloc(HeapObj::Array(items));
        self.frames[fidx].args_id = Some(aid);
        aid
    }

    pub fn current_package(&self) -> SymId {
        self.frames.last().map(|f| f.package).unwrap_or(self.current_pkg)
    }

    pub fn caller_package(&self) -> SymId {
        if self.frames.len() >= 2 {
            self.frames[self.frames.len() - 2].package
        } else {
            SymId::MAIN
        }
    }

    pub fn caller_context(&self) -> Context {
        self.frames.last().map(|f| f.call_ctx).unwrap_or(Context::Void)
    }

    pub fn current_line(&self) -> u32 {
        let Some(f) = self.frames.last() else { return 0; };
        let ip = f.ip.saturating_sub(1);
        self.subs[f.func_id as usize].lines.get(ip).copied().unwrap_or(0)
    }

    pub fn current_file(&self) -> String {
        let Some(f) = self.frames.last() else { return "-e".to_owned(); };
        self.interner.resolve(self.subs[f.func_id as usize].file).to_owned()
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

    pub fn set_stdin_bytes(&mut self, bytes: Vec<u8>) {
        let stdin_id = self
            .heap
            .alloc(HeapObj::Io(Box::new(IoObj::from_in_memory_read(bytes))));
        self.set_glob_io(SymId::MAIN, SymId::STDIN, stdin_id);
        self.heap.release_id(stdin_id);
        if let Some(old_io) = self.argv_io.take() {
            self.heap.release_id(old_io);
        }
        self.argv_idx = 0;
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
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(data);
        Ok(())
    }

    pub fn write_to_handle(&mut self, fh: Option<Value>, data: &[u8]) -> VmResult<()> {
        let target_io = if let Some(fh_v) = fh {
            self.resolve_io_id(fh_v)
        } else {
            self.selected_fh.or_else(|| self.get_std_io(SymId::STDOUT))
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
                TargetKind::Stderr => return self.write_stderr(data),
                TargetKind::Other => {
                    let sync = if let Some(HeapObj::Io(io)) = self.heap.get_mut(io_id) {
                        let _ = io.write_bytes(data);
                        if let IoInner::InMemoryWrite(ref buf, Some(cell_id)) = io.inner {
                            Some((cell_id, String::from_utf8_lossy(buf).into_owned()))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some((cell_id, data_str)) = sync {
                        let sv = self.heap.alloc_str(data_str);
                        self.heap.cell_set(cell_id, sv);
                        self.heap.release(sv);
                    }
                    return Ok(());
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
            return Ok(());
        }
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(data);
        Ok(())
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
        // xorshift64*
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        let r = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        (r >> 11) as f64 / ((1u64 << 53) as f64)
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
        if visited.insert(SymId::UNIVERSAL) {
            order.push(SymId::UNIVERSAL);
        }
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
        if visited.insert(SymId::UNIVERSAL) {
            order.push(SymId::UNIVERSAL);
        }
        order
    }

    fn direct_isa_parents(&mut self, pkg: SymId) -> Vec<SymId> {
        let Some(isa_id) = self.get_global_array_opt(pkg, SymId::ISA) else {
            return Vec::new();
        };
        let names: Vec<String> = match self.heap.get(isa_id) {
            Some(HeapObj::Array(arr)) => arr
                .iter()
                .map(|v| v.to_perl_string(&self.heap, &self.interner).into_owned())
                .collect(),
            _ => return Vec::new(),
        };
        names.into_iter().map(|s| self.interner.intern(&s)).collect()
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

    fn dfs_mro(&self, pkg: SymId, order: &mut Vec<SymId>, visited: &mut FxHashSet<SymId>) {
        if !visited.insert(pkg) {
            return;
        }
        order.push(pkg);
        if let Some(isa_id) = self.get_global_array_opt(pkg, SymId::ISA) {
            if let Some(HeapObj::Array(arr)) = self.heap.get(isa_id) {
                let parents: Vec<SymId> = arr
                    .iter()
                    .filter_map(|v| {
                        let s = v.to_perl_string(&self.heap, &self.interner);
                        self.interner.get(&s)
                    })
                    .collect();
                for p in parents {
                    self.dfs_mro(p, order, visited);
                }
            }
        }
    }

    fn lookup_method(&mut self, pkg: SymId, method: SymId, skip_self: bool) -> Option<(SubEntry, bool, SymId)> {
        if !self.universal_loaded
            && (pkg == SymId::UNIVERSAL
                || method == SymId::ISA_METHOD
                || method == SymId::CAN
                || method == SymId::DOES)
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
        for &cls in &mro[start.min(mro.len())..] {
            if let Some(code_val) = self.find_sub_in_pkg(cls, method) {
                let entry = self.sub_entry_from_value(code_val)?;
                if !skip_self {
                    if let SubEntry::Perl { func_id: fid_c, ref upvalues } = entry {
                        let cid = if upvalues.is_empty() {
                            GcId(0)
                        } else {
                            code_val.as_heap().unwrap_or(GcId(0))
                        };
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
    fn ensure_builtin_pkg_loaded(&mut self, pkg: SymId) {
        if pkg == self.utf8_sym && !self.utf8_loaded {
            self.utf8_loaded = true;
            let _ = crate::stdlib::load_module(self, "utf8", false, None, SymId::MAIN);
        } else if pkg == self.re_sym && !self.re_loaded {
            self.re_loaded = true;
            let _ = crate::stdlib::load_module(self, "re", false, None, SymId::MAIN);
        } else if pkg == SymId::UNIVERSAL && !self.universal_loaded {
            self.ensure_universal_loaded();
        }
    }

    pub fn call_named_sub(&mut self, pkg: SymId, name: SymId, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
        self.ensure_builtin_pkg_loaded(pkg);
        if let Some(code_val) = self.find_sub_in_pkg(pkg, name) {
            return self.call_value(code_val, args, ctx);
        }
        if let Some(code_val) = self.find_sub_in_pkg(SymId::MAIN, name) {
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
        Err(format!(
            "Undefined subroutine &{}::{} called",
            self.interner.resolve(pkg),
            self.interner.resolve(name)
        ))
    }

    pub fn call_value(&mut self, callee: Value, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
        let Some(cid) = callee.as_heap() else {
            return Err("Not a CODE reference".to_owned());
        };
        let (func_id, upvalues) = match self.heap.get(cid) {
            Some(HeapObj::Closure { func_id, upvalues, .. }) => (*func_id, upvalues.clone()),
            _ => return Err("Not a CODE reference".to_owned()),
        };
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

    pub fn drain_destroys(&mut self) {
        if self.destroy_depth >= 64 || self.heap.pending_destroys.is_empty() {
            return;
        }
        self.destroy_depth += 1;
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
                            .find_map(|&cls| self.find_sub_in_pkg(cls, SymId::DESTROY).map(|cv| (cls, cv)));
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
                            if let Some(obj) = self.pending_die_obj.take() {
                                self.heap.release(obj);
                            }
                            let msg = format!(
                                "\t(in cleanup) {}",
                                if e.ends_with('\n') {
                                    e
                                } else {
                                    format!("{}\n", e)
                                }
                            );
                            let _ = self.write_stderr(msg.as_bytes());
                        }
                    }
                }
                self.heap.finish_destroy(pending);
            }
        }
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
        let num_regs = self.subs[func_id as usize].num_regs as usize;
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
            warn_flags::NONE
        };
        let prev_lw = self.list_written;
        self.list_written = false;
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
            prev_list_written: prev_lw,
        });
        Ok(())
    }

    fn push_frame_from_list_buf(
        &mut self,
        func_id: u32,
        inv_opt: Option<Value>,
        upvalues: Vec<GcId>,
        dst_reg: Option<Reg>,
        ctx: Context,
    ) -> VmResult<()> {
        if self.frames.len() >= MAX_CALL_DEPTH {
            for old in self.list_buf.drain(..) {
                self.heap.release(old);
            }
            for u in upvalues {
                self.heap.release_id(u);
            }
            return Err("Deep recursion: call stack limit exceeded\n".to_owned());
        }
        let base_reg = self.regs.len();
        let num_regs = self.subs[func_id as usize].num_regs as usize;
        self.regs.resize(base_reg + num_regs.max(1), Value::UNDEF);
        let arg_base = self.arg_stack.len();
        if let Some(inv) = inv_opt {
            self.heap.retain(inv);
            self.arg_stack.push(inv);
        }
        let extra = self.list_buf.len();
        if extra > 0 {
            self.arg_stack.extend(self.list_buf.drain(..));
        }
        let arg_len = (inv_opt.is_some() as usize) + extra;
        let sub = &self.subs[func_id as usize];
        let pkg = sub.package;
        let warnings_mask = if sub.uses_warnings {
            sub.warnings_mask
        } else {
            warn_flags::NONE
        };
        let prev_lw = self.list_written;
        self.list_written = false;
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
            return_to_host: false,
            eval_text: None,
            method_ctx: None,
            prev_list_written: prev_lw,
        });
        Ok(())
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
        if self.method_ic16_epoch != self.isa_epoch {
            self.method_ic16 = [(SymId::EMPTY, SymId::EMPTY, u32::MAX, SymId::EMPTY, GcId(0)); 16];
            self.method_ic16_epoch = self.isa_epoch;
        }
        let slot = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
        self.method_ic16[slot] = (pkg, method, fid, owner_pkg, code_cid);
    }

    #[inline]
    fn take_upval_vec(&mut self, src: &[GcId]) -> Vec<GcId> {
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
    fn recycle_upval_vec(&mut self, mut v: Vec<GcId>) {
        if v.capacity() > 0 && v.capacity() <= 8 && self.upval_vec_pool.len() < 64 {
            v.clear();
            self.upval_vec_pool.push(v);
        }
    }

    fn pop_frame(&mut self) -> CallFrame {
        let mut f = self.frames.pop().unwrap();
        let rem_depth = self.frames.len();
        while self.try_stack.last().map(|t| t.frame_depth > rem_depth).unwrap_or(false) {
            self.try_stack.pop();
        }
        if f.call_ctx != Context::List {
            self.list_written = f.prev_list_written;
        } else {
            self.list_written = true;
        }
        self.local_marks.truncate(f.local_marks_len);
        // Restore dynamic `local` bindings
        if self.local_undo.len() > f.local_undo_mark {
            self.restore_locals_to(f.local_undo_mark);
        }
        // Immediately wipe & release ALL registers (eliminates classic Perl pad retention!)
        for i in f.base_reg..self.regs.len() {
            let v = self.regs[i];
            if v.is_heap() {
                self.regs[i] = Value::UNDEF;
                self.heap.release(v);
            }
        }
        self.regs.truncate(f.base_reg);
        // Release arg_stack slice (from original base to cover any `ShiftArg`) and lazily-materialized `@_` if any
        for i in f.arg_orig_base..self.arg_stack.len() {
            let v = self.arg_stack[i];
            if v.is_heap() {
                self.heap.release(v);
            }
        }
        self.arg_stack.truncate(f.arg_orig_base);
        if let Some(aid) = f.args_id {
            self.heap.release_id(aid);
        }
        for &u in &f.upvalues {
            self.heap.release_id(u);
        }
        let uv = std::mem::take(&mut f.upvalues);
        self.recycle_upval_vec(uv);
        if !self.pos_map.is_empty() {
            self.pos_map.retain_alive(f.base_reg, &self.heap);
        }
        if !self.heap.pending_destroys.is_empty() {
            self.drain_destroys();
        }
        f
    }

    fn restore_locals_to(&mut self, mark: usize) {
        while self.local_undo.len() > mark {
            match self.local_undo.pop().unwrap() {
                LocalUndo::GlobalScalar { pkg, name, old } => {
                    self.set_global_scalar(pkg, name, old);
                    self.heap.release(old);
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
                        self.sync_sig_entry(&sk, old.unwrap_or(Value::UNDEF));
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
    fn effective_call_ctx(&self, fidx: usize, ip: usize, dst: Reg, ctx: Context) -> Context {
        let fid = self.frames[fidx].func_id as usize;
        resolve_effective_call_ctx(&self.subs[fid].ops, ip, dst, ctx, self.frames[fidx].call_ctx)
    }

    fn eval_block_ctx(&self, fidx: usize, ip: usize, dst: Reg) -> Context {
        let caller_ctx = self.frames[fidx].call_ctx;
        let fid = self.frames[fidx].func_id as usize;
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

    fn unwind_eval_regs(&mut self, tf: &TryFrame) {
        if tf.frame_depth == 0 || tf.frame_depth > self.frames.len() {
            return;
        }
        let f = &self.frames[tf.frame_depth - 1];
        let fid = f.func_id as usize;
        let base = f.base_reg;
        let end = tf.catch_ip.min(self.subs[fid].ops.len());
        let mut regs_to_clear: Vec<Reg> = Vec::new();
        let mut i = tf.push_ip + 1;
        while i < end {
            match self.subs[fid].ops[i] {
                Op::PushTry { catch_target, .. } => {
                    let next = catch_target as usize;
                    if next > i {
                        i = next;
                        continue;
                    }
                }
                Op::ClearReg { reg } => {
                    if reg != tf.dst_reg {
                        regs_to_clear.push(reg);
                    }
                }
                Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                    let s = start as usize;
                    let e = s + count as usize;
                    for r in (s..e).rev() {
                        regs_to_clear.push(r as Reg);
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
        let mut ti = 0usize;
        for fi in 1..self.frames.len() {
            while ti < self.try_stack.len() && self.try_stack[ti].frame_depth == fi {
                let tf = &self.try_stack[ti];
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
                    true,
                    None,
                    None,
                )
            } else {
                (
                    format!(
                        "{}::{}",
                        self.interner.resolve(callee_sub.default_package),
                        self.interner.resolve(callee_sub.name)
                    ),
                    true,
                    None,
                    None,
                )
            };
            entries.push((pkg, file, line, sub_name, has_args, callee.call_ctx, eval_text, is_req));
        }
        while ti < self.try_stack.len() && self.try_stack[ti].frame_depth == self.frames.len() {
            let tf = &self.try_stack[ti];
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
    fn set_reg_owned(&mut self, base: usize, r: Reg, val: Value) {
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
            | Op::AddImm { dst, .. }
            | Op::Sub { dst, .. }
            | Op::Mul { dst, .. }
            | Op::Div { dst, .. }
            | Op::Mod { dst, .. }
            | Op::ModImm { dst, .. }
            | Op::Pow { dst, .. }
            | Op::Neg { dst, .. }
            | Op::BitAnd { dst, .. }
            | Op::BitOr { dst, .. }
            | Op::BitXor { dst, .. }
            | Op::BitNot { dst, .. }
            | Op::Shl { dst, .. }
            | Op::Shr { dst, .. }
            | Op::Not { dst, .. }
            | Op::IsDefined { dst, .. }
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
        let fid = self.frames[fidx].func_id as usize;
        let base = self.frames[fidx].base_reg;
        let ops = &self.subs[fid].ops;
        let mut cur = op_idx;
        let mut limit = 24usize;
        loop {
            let clobbered = ((cur + 1)..end_ip.min(ops.len()))
                .any(|k| Self::op_writes_reg(&ops[k], reg));
            if !clobbered {
                return Some(self.regs[base + reg as usize]);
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
        let fid = self.frames[fidx].func_id as usize;
        let base = self.frames[fidx].base_reg;
        let mut cur_reg = reg;
        let mut search_end = cur_ip.min(self.subs[fid].ops.len());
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
            let op = self.subs[fid].ops[j];
            match op {
                Op::LoadGlobal { dst, sigil: GlobalSigil::Scalar, pkg, name } if dst == cur_reg => {
                    let cid = self.ensure_global_scalar_cell(pkg, name);
                    return PosKey::Cell(cid, self.heap.slot_gen(cid));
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
                Op::ArrayGetImm { dst, target, idx } if dst == cur_reg => {
                    if let Some(tv) = self.resolve_reg_live_at(fidx, j, cur_ip, target) {
                        if let Some(aid) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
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
                let s = self.interner.resolve(g.0).to_owned();
                self.heap.alloc_str(s)
            }
            _ => Value::UNDEF,
        }
    }

    fn assign_glob_to_id(&mut self, dst_gid: GcId, v: Value) {
        if v.is_small_str() || matches!(v.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_))) {
            let (pkg, name) = match self.heap.get(dst_gid) {
                Some(HeapObj::Glob(g)) => (g.package, g.name),
                _ => return,
            };
            self.assign_glob_value(pkg, name, v);
            return;
        }
        let Some(target) = v.as_heap() else { return };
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
                let (io, sc, ar, ha, co) = (src_g.io, src_g.scalar, src_g.array, src_g.hash, src_g.code);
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
                let slot_kind = match self.heap.get(tid) {
                    Some(HeapObj::ScalarCell(_)) => 1u8,
                    Some(HeapObj::Array(_)) => 2u8,
                    Some(HeapObj::Hash(_)) => 3u8,
                    Some(HeapObj::Closure { .. }) => 4u8,
                    Some(HeapObj::Io(_)) => 5u8,
                    _ => 0u8,
                };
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

    fn assign_glob_value(&mut self, pkg: SymId, name: SymId, v: Value) {
        // Symbolic typeglob alias `*Bar = "Foo"`
        if v.is_small_str() || matches!(v.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_))) {
            let name_s = v.to_perl_string(&self.heap, &self.interner).into_owned();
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
                Some(HeapObj::Closure { .. }) => {
                    self.set_sub_val(pkg, name, v);
                }
                Some(HeapObj::Glob(src_g)) => {
                    for e in &mut self.container_ic4 {
                        e.1 = SymId::EMPTY;
                    }
                    for e in &mut self.scalar_ic4 {
                        e.0 = SymId::EMPTY;
                    }
                    self.isa_epoch += 1;
                    let (io, sc, ar, ha, co) =
                        (src_g.io, src_g.scalar, src_g.array, src_g.hash, src_g.code);
                    let dst_gid = self.get_or_create_glob(pkg, name);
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
                }
                Some(HeapObj::Io(_)) => {
                    self.set_glob_io(pkg, name, target);
                }
                Some(HeapObj::Ref(tid)) | Some(HeapObj::WeakRef(tid, _)) => {
                    let tid = *tid;
                    let slot_kind = match self.heap.get(tid) {
                        Some(HeapObj::ScalarCell(_)) => 1u8,
                        Some(HeapObj::Array(_)) => 2u8,
                        Some(HeapObj::Hash(_)) => 3u8,
                        Some(HeapObj::Closure { .. }) => 4u8,
                        Some(HeapObj::Io(_)) => 5u8,
                        _ => 0u8,
                    };
                    if slot_kind != 0 {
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
                        }
                    }
                }
                _ => {}
            }
        }
    }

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
                    self.stash_hashes.insert(hid, child_pkg);
                }
            }
            return;
        }
        let sym = self.interner.intern(key);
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

    fn run_loop(&mut self, stop_depth: usize) -> VmResult<Value> {
        let mut last_ret = Value::UNDEF;

        loop {
            if self.frames.len() <= stop_depth {
                return Ok(last_ret);
            }
            // Fast frame snapshot kept in local registers across non-call ops.
            let mut fidx = self.frames.len() - 1;
            let mut ip = self.frames[fidx].ip;
            let mut arg_base_out = self.frames[fidx].arg_base;
            let mut arg_len_out = self.frames[fidx].arg_len;
            let mut list_written_out = self.list_written;
            let op = {
                let subs = &self.subs;
                let mut sub = &subs[self.frames[fidx].func_id as usize];
                let mut ops = &sub.ops;
                let vm_uses_match_vars = self.uses_match_vars;
                let main_stash_id = if !self.const_subs.is_empty() {
                    self.get_global_hash_opt(SymId::MAIN, SymId::EMPTY)
                } else {
                    None
                };
                let warn_flag_on = self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
                let frames = &mut self.frames;
                let regs_all = &mut self.regs;
                let mut regs = &mut regs_all[frames[fidx].base_reg..];
                let heap = &mut self.heap;
                let jit_loops = &mut self.jit_loops;
                let jit_rejected = &mut self.jit_rejected;
                let arg_stack = &mut self.arg_stack;
                let arg_base = &mut arg_base_out;
                let arg_len = &mut arg_len_out;
                let list_buf = &mut self.list_buf;
                let last_captures = &mut self.last_captures;
                let last_match_pos = &mut self.last_match_pos;
                let pos_map = &mut self.pos_map;
                let ascii_str_cache = &mut self.ascii_str_cache;
                let bytes_capture_locs = &mut self.bytes_capture_locs;
                let irs_cell = self.irs_cell;
                let underscore_cell = self.underscore_cell;
                let lineno_cell = self.lineno_cell;
                let argv_io_opt = self.argv_io;
                let cached_split_arr = &mut self.cached_split_arr;
                let mut last_non_jit_back_ip: usize = usize::MAX;
                let nl_val = Value::from_small_str("\n").unwrap();
                let scalar_ic4 = &self.scalar_ic4;
                let container_ic4 = &self.container_ic4;
                let method_ic16 = &self.method_ic16;
                let method_ic16_epoch = self.method_ic16_epoch;
                let sub_ic16 = &self.sub_ic16;
                let sub_ic16_epoch = self.sub_ic16_epoch;
                let upval_vec_pool = &mut self.upval_vec_pool;
                let local_undo = &mut self.local_undo;
                let local_marks = &self.local_marks;
                let disable_jit = self.disable_jit;
                let isa_epoch = self.isa_epoch;
                let has_overloads = !self.overloads.is_empty();
                let has_tied_scalars = !self.tied_scalars.is_empty();
                let has_tied_containers = !self.tied_arrays.is_empty() || !self.tied_hashes.is_empty();
                let has_deleted_array_slots = !self.deleted_array_slots.is_empty();
                let has_stash_hashes = !self.stash_hashes.is_empty();
                let has_sig_handlers = self.has_sig_handlers;
                let try_stack = &self.try_stack;
                let next_method_sym = self.next_method_sym;
                let maybe_next_method_sym = self.maybe_next_method_sym;
                let sig_hash_id = self.sig_hash_id;
                let isa_array_mask = self.isa_array_mask;
                let mut ops_len = ops.len();
                loop {
                    if ip >= ops_len {
                        break None;
                    }
                    let cur_op = unsafe { *ops.get_unchecked(ip) };
                    ip += 1;
                    match cur_op {
                        Op::LoadConst { dst, idx } => {
                            let v = sub.const_vals[idx as usize];
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = v;
                            if old.is_heap() {
                                heap.release(old);
                            }
                        }
                        Op::LoadUndef { dst } => {
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = Value::UNDEF;
                            if old.is_heap() {
                                heap.release(old);
                                if !heap.pending_destroys.is_empty() {
                                    break Some(Op::DrainDestroys);
                                }
                            }
                        }
                        Op::LoadStr { dst, idx } => {
                            let v = sub.const_str_vals[idx as usize];
                            if v.is_heap() {
                                heap.retain(v);
                            }
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = v;
                            if old.is_heap() {
                                heap.release(old);
                            }
                        }
                        Op::ClearReg { reg } => {
                            let slot = &mut regs[reg as usize];
                            let old = *slot;
                            *slot = Value::UNDEF;
                            if old.is_heap() {
                                heap.release(old);
                                if !pos_map.is_empty() {
                                    pos_map.retain_alive(usize::MAX, heap);
                                }
                                if !heap.pending_destroys.is_empty() {
                                    break Some(Op::DrainDestroys);
                                }
                            }
                        }
                        Op::ClearRegs { start, count } => {
                            let s = start as usize;
                            let e = s + count as usize;
                            for r in (s..e).rev() {
                                let slot = &mut regs[r];
                                let old = *slot;
                                *slot = Value::UNDEF;
                                if old.is_heap() {
                                    heap.release(old);
                                }
                            }
                            if !pos_map.is_empty() {
                                pos_map.retain_alive(usize::MAX, heap);
                            }
                            if !heap.pending_destroys.is_empty()
                                || heap.purple_len() >= heap.cycle_threshold()
                            {
                                break Some(Op::DrainDestroys);
                            }
                            continue;
                        }
                        Op::ClearRegsKeepStr { start, count } => {
                            let s = start as usize;
                            let e = s + count as usize;
                            let mut released_any = false;
                            for r in (s..e).rev() {
                                if let Some(id) = regs[r].as_heap() {
                                    if heap.release_unless_small_str(id) {
                                        regs[r] = Value::UNDEF;
                                        released_any = true;
                                    }
                                }
                            }
                            if released_any
                                && (!heap.pending_destroys.is_empty()
                                    || heap.purple_len() >= heap.cycle_threshold())
                            {
                                break Some(Op::DrainDestroys);
                            }
                            continue;
                        }
                        Op::DrainDestroys => {
                            if heap.pending_destroys.is_empty()
                                && heap.purple_len() < heap.cycle_threshold()
                            {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::ClearList => {
                            list_written_out = false;
                            if !list_buf.is_empty() {
                                for v in list_buf.drain(..) {
                                    if v.is_heap() {
                                        heap.release(v);
                                    }
                                }
                            }
                        }
                        Op::PushList { src } => {
                            let v = regs[src as usize];
                            if v.is_heap() {
                                heap.retain(v);
                            }
                            list_buf.push(v);
                        }
                        Op::NewHashRefFromList { dst } => {
                            let len = list_buf.len();
                            if len == 0 {
                                let rv = heap.alloc_hash_ref(PerlHash::Small {
                                    entries: [(Value::UNDEF, Value::UNDEF); 4],
                                    len: 0,
                                });
                                let slot = &mut regs[dst as usize];
                                let old_dst = *slot;
                                *slot = rv;
                                if old_dst.is_heap() {
                                    heap.release(old_dst);
                                }
                                continue;
                            }
                            if len == 2 {
                                let kv = list_buf[0];
                                if kv.is_small_str() {
                                    let vv = list_buf[1];
                                    list_buf.clear();
                                    let rv = heap.alloc_hash_ref(PerlHash::Small {
                                        entries: [(kv, vv), (Value::UNDEF, Value::UNDEF), (Value::UNDEF, Value::UNDEF), (Value::UNDEF, Value::UNDEF)],
                                        len: 1,
                                    });
                                    let slot = &mut regs[dst as usize];
                                    let old_dst = *slot;
                                    *slot = rv;
                                    if old_dst.is_heap() {
                                        heap.release(old_dst);
                                    }
                                    continue;
                                }
                            } else if len <= 8 && (len % 2 == 0) {
                                let mut all_small = true;
                                let mut i = 0;
                                while i < len {
                                    if !list_buf[i].is_small_str() {
                                        all_small = false;
                                        break;
                                    }
                                    i += 2;
                                }
                                if all_small {
                                    let mut entries = [(Value::UNDEF, Value::UNDEF); 4];
                                    let mut elen = 0u8;
                                    let mut j = 0;
                                    while j < len {
                                        let kv = list_buf[j];
                                        let vv = list_buf[j + 1];
                                        let mut found = false;
                                        for k in 0..(elen as usize) {
                                            if entries[k].0 == kv {
                                                let old = entries[k].1;
                                                entries[k].1 = vv;
                                                if old.is_heap() {
                                                    heap.release(old);
                                                }
                                                found = true;
                                                break;
                                            }
                                        }
                                        if !found {
                                            entries[elen as usize] = (kv, vv);
                                            elen += 1;
                                        }
                                        j += 2;
                                    }
                                    list_buf.clear();
                                    let rv = heap.alloc_hash_ref(PerlHash::Small { entries, len: elen });
                                    let slot = &mut regs[dst as usize];
                                    let old_dst = *slot;
                                    *slot = rv;
                                    if old_dst.is_heap() {
                                        heap.release(old_dst);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::ModImm { dst, src, imm } => {
                            let va = regs[src as usize];
                            if let Some(ia) = va.as_inline_int() {
                                let m = imm as i64;
                                let r = if ia >= 0 { ((ia as u64) % (imm as u64)) as i64 } else { perl_mod_i64(ia, m) };
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = Value::from_i48_unchecked(r);
                                if old.is_heap() {
                                    heap.release(old);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::LoadCell { dst, cell } => {
                            if has_tied_scalars {
                                break Some(cur_op);
                            }
                            let cv = regs[cell as usize];
                            let mut val = if let Some(cid) = cv.as_heap() {
                                heap.cell_get(cid)
                            } else {
                                cv
                            };
                            if let Some(vid) = val.as_heap() {
                                if let Some(HeapObj::WeakRef(tid, gen)) = heap.get(vid) {
                                    if !heap.is_alive_gen(*tid, *gen) {
                                        val = Value::UNDEF;
                                        if let Some(cid) = cv.as_heap() {
                                            heap.cell_set(cid, Value::UNDEF);
                                        }
                                    }
                                }
                                if val.is_heap() {
                                    heap.retain(val);
                                }
                            }
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = val;
                            if old.is_heap() {
                                heap.release(old);
                            }
                            continue;
                        }
                        Op::NewArrayFromList { dst } => {
                            list_written_out = false;
                            let mut vec = heap.take_scratch_vec();
                            vec.extend(list_buf.drain(..));
                            let id = heap.alloc(HeapObj::Array(vec));
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = Value::from_heap(id);
                            if old.is_heap() {
                                heap.release(old);
                            }
                            continue;
                        }
                        Op::LoadCapture { dst, idx } => {
                            let v = if idx >= 1 {
                                last_captures.load_val((idx - 1) as usize, heap)
                            } else {
                                Value::UNDEF
                            };
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = v;
                            if old.is_heap() {
                                heap.release(old);
                            }
                            continue;
                        }
                        Op::NewArrayRefFromList { dst } => {
                            let mut vec = heap.take_scratch_vec();
                            vec.extend(list_buf.drain(..));
                            let rv = heap.alloc_array_ref(vec);
                            let slot = &mut regs[dst as usize];
                            let old_dst = *slot;
                            *slot = rv;
                            if old_dst.is_heap() {
                                heap.release(old_dst);
                            }
                            continue;
                        }
                        Op::NewArrayRef1 { dst, val } => {
                            let v = regs[val as usize];
                            if v.is_heap() {
                                heap.retain(v);
                            }
                            let rv = heap.alloc_array_ref1(v);
                            let slot = &mut regs[dst as usize];
                            let old_dst = *slot;
                            *slot = rv;
                            if old_dst.is_heap() {
                                heap.release(old_dst);
                            }
                            continue;
                        }
                        Op::IndexGet { dst, target, key, is_hash: true } => {
                            if has_tied_containers || has_overloads || has_stash_hashes {
                                break Some(cur_op);
                            }
                            let tv = regs[target as usize];
                            let kv = regs[key as usize];
                            let rv_opt = if let Some(id) = tv.as_heap() {
                                if kv.is_small_str() {
                                    if let Some(tid) = heap.resolve_hash_id(id) {
                                        if let Some(HeapObj::Hash(m)) = heap.get(tid) {
                                            match m.get_by_val(kv, "") {
                                                Some(v) => Some(v),
                                                None if main_stash_id == Some(tid) => None,
                                                None => Some(Value::UNDEF),
                                            }
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                } else if let Some(ki) = kv.as_inline_int() {
                                    let mut buf = [0u8; 24];
                                    let len = write_i64_at_ptr(ki, buf.as_mut_ptr());
                                    if len <= 6 {
                                        let skv = unsafe { Value::from_small_bytes_unchecked(&buf[..len]) };
                                        if let Some(tid) = heap.resolve_hash_id(id) {
                                            if let Some(HeapObj::Hash(m)) = heap.get(tid) {
                                                Some(m.get_by_val(skv, "").unwrap_or(Value::UNDEF))
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        }
                                    } else {
                                        let ks = unsafe { std::str::from_utf8_unchecked(&buf[..len]) };
                                        if let Some(tid) = heap.resolve_hash_id(id) {
                                            if let Some(HeapObj::Hash(m)) = heap.get(tid) {
                                                Some(m.get_str(ks).unwrap_or(Value::UNDEF))
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        }
                                    }
                                } else if let Some(kid) = kv.as_heap() {
                                    heap.hash_get_by_str_id(id, kid)
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            if let Some(rv) = rv_opt {
                                if rv.is_heap() {
                                    heap.retain(rv);
                                }
                                let slot = &mut regs[dst as usize];
                                let old_dst = *slot;
                                *slot = rv;
                                if old_dst.is_heap() {
                                    heap.release(old_dst);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::HashGetConst { dst, target, key_idx } => {
                            if has_tied_containers || has_overloads || has_stash_hashes {
                                break Some(cur_op);
                            }
                            let kv = sub.const_str_vals[key_idx as usize];
                            let tv = regs[target as usize];
                            if let Some(tid) = tv.as_heap().and_then(|id| heap.resolve_hash_id(id)) {
                                if let Some(HeapObj::Hash(m)) = heap.get(tid) {
                                    let rv = if kv.is_small_str() {
                                        m.get_by_val(kv, "").unwrap_or(Value::UNDEF)
                                    } else if let Some(ks) = sub.const_strs.get(key_idx as usize) {
                                        m.get_str(ks).unwrap_or(Value::UNDEF)
                                    } else {
                                        break Some(cur_op);
                                    };
                                    if rv.is_heap() {
                                        heap.retain(rv);
                                    }
                                    let slot = &mut regs[dst as usize];
                                    let old_dst = *slot;
                                    *slot = rv;
                                    if old_dst.is_heap() {
                                        heap.release(old_dst);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::IndexSet { target, key, val, is_hash: false } => {
                            if has_tied_containers || has_overloads || !pos_map.is_empty() {
                                break Some(cur_op);
                            }
                            let tv = regs[target as usize];
                            let kv = regs[key as usize];
                            if let (Some(tid), Some(idx)) = (tv.as_ref_target(heap).or_else(|| tv.as_heap()), kv.as_inline_int()) {
                                if (isa_array_mask & (1u64 << (tid.0 & 63))) != 0 {
                                    break Some(cur_op);
                                }
                                if idx >= 0 && (idx as usize) < 1_048_576 {
                                    let u = idx as usize;
                                    let is_lv = match heap.get(tid) {
                                        Some(HeapObj::Array(arr)) => arr.get(u).and_then(|v| v.as_heap()).map(|eid| matches!(heap.get(eid), Some(HeapObj::LvalueElem { .. }))).unwrap_or(false),
                                        _ => false,
                                    };
                                    if is_lv {
                                        break Some(cur_op);
                                    }
                                    if let Some(HeapObj::Array(arr)) = heap.get_mut(tid) {
                                        let vv = regs[val as usize];
                                        if u >= arr.len() {
                                            arr.resize(u + 1, Value::UNDEF);
                                        }
                                        let old = arr[u];
                                        arr[u] = vv;
                                        if vv.is_heap() {
                                            heap.retain(vv);
                                        }
                                        if old.is_heap() {
                                            heap.release(old);
                                        }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::ArraySetImm { target, idx, val } => {
                            if has_tied_containers || has_overloads || has_deleted_array_slots || !pos_map.is_empty() {
                                break Some(cur_op);
                            }
                            let tv = regs[target as usize];
                            if let Some(tid) = tv.as_ref_target(heap).or_else(|| tv.as_heap()) {
                                if (isa_array_mask & (1u64 << (tid.0 & 63))) != 0 {
                                    break Some(cur_op);
                                }
                                let u = idx as usize;
                                let mut need_lv_check: Option<GcId> = None;
                                let mut done_old: Option<Value> = None;
                                if let Some(HeapObj::Array(arr)) = heap.get_mut(tid) {
                                    if u < arr.len() {
                                        if let Some(eid) = arr[u].as_heap() {
                                            need_lv_check = Some(eid);
                                        } else {
                                            let vv = regs[val as usize];
                                            let prev = arr[u];
                                            arr[u] = vv;
                                            done_old = Some(prev);
                                        }
                                    } else {
                                        let vv = regs[val as usize];
                                        if u == arr.len() {
                                            arr.push(vv);
                                        } else {
                                            arr.resize(u + 1, Value::UNDEF);
                                            arr[u] = vv;
                                        }
                                        done_old = Some(Value::UNDEF);
                                    }
                                }
                                if let Some(eid) = need_lv_check {
                                    if matches!(heap.get(eid), Some(HeapObj::LvalueElem { .. })) {
                                        break Some(cur_op);
                                    }
                                    if let Some(HeapObj::Array(arr)) = heap.get_mut(tid) {
                                        let vv = regs[val as usize];
                                        let prev = arr[u];
                                        arr[u] = vv;
                                        done_old = Some(prev);
                                    }
                                }
                                if let Some(old) = done_old {
                                    let vv = regs[val as usize];
                                    if vv.is_heap() {
                                        heap.retain(vv);
                                    }
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::HashSetConst { target, key_idx, val } => {
                            if has_tied_containers || has_overloads || has_stash_hashes || !pos_map.is_empty() {
                                break Some(cur_op);
                            }
                            let kv = sub.const_str_vals[key_idx as usize];
                            let tv = regs[target as usize];
                            let vv = regs[val as usize];
                            if kv.is_small_str() {
                                if let Some(tid) = tv.as_heap().and_then(|id| heap.resolve_hash_id(id)) {
                                    if sig_hash_id == tid {
                                        break Some(cur_op);
                                    }
                                    if let Some(HeapObj::Hash(m)) = heap.get_mut(tid) {
                                        let old = m.insert_small_key(kv, vv);
                                        if vv.is_heap() {
                                            heap.retain(vv);
                                        }
                                        if let Some(ov) = old {
                                            if ov.is_heap() {
                                                heap.release(ov);
                                            }
                                        }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::ArrayGetImm { dst, target, idx } => {
                            if has_tied_containers || has_overloads {
                                break Some(cur_op);
                            }
                            let tv = regs[target as usize];
                            if let Some(id) = tv.as_heap() {
                                let arr_opt = match heap.get(id) {
                                    Some(HeapObj::Array(arr)) => Some(arr),
                                    Some(HeapObj::Ref(tid)) => match heap.get(*tid) {
                                        Some(HeapObj::Array(arr)) => Some(arr),
                                        _ => None,
                                    },
                                    Some(HeapObj::WeakRef(tid, gen)) if heap.is_alive_gen(*tid, *gen) => {
                                        match heap.get(*tid) {
                                            Some(HeapObj::Array(arr)) => Some(arr),
                                            _ => None,
                                        }
                                    }
                                    _ => None,
                                };
                                if let Some(arr) = arr_opt {
                                    let rv = arr.get(idx as usize).copied().unwrap_or(Value::UNDEF);
                                    if rv.is_heap() {
                                        heap.retain(rv);
                                    }
                                    let slot = &mut regs[dst as usize];
                                    let old_dst = *slot;
                                    *slot = rv;
                                    if old_dst.is_heap() {
                                        heap.release(old_dst);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::IndexGet { dst, target, key, is_hash: false } => {
                            if has_tied_containers || has_overloads {
                                break Some(cur_op);
                            }
                            let tv = regs[target as usize];
                            let kv = regs[key as usize];
                            if let (Some(tid), Some(idx)) = (tv.as_ref_target(heap).or_else(|| tv.as_heap()), kv.as_inline_int()) {
                                if idx >= 0 {
                                    if let Some(HeapObj::Array(arr)) = heap.get(tid) {
                                        let rv = arr.get(idx as usize).copied().unwrap_or(Value::UNDEF);
                                        if rv.is_heap() {
                                            heap.retain(rv);
                                        }
                                        let slot = &mut regs[dst as usize];
                                        let old_dst = *slot;
                                        *slot = rv;
                                        if old_dst.is_heap() {
                                            heap.release(old_dst);
                                        }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::MakeRef { dst, src } => {
                            let v = regs[src as usize];
                            if let Some(tid) = v.as_heap() {
                                let rv = heap.alloc_ref(tid);
                                let slot = &mut regs[dst as usize];
                                let old_dst = *slot;
                                *slot = rv;
                                if old_dst.is_heap() {
                                    heap.release(old_dst);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::IndexSet { target, key, val, is_hash: true } => {
                            if has_tied_containers || has_overloads || has_stash_hashes || !pos_map.is_empty() {
                                break Some(cur_op);
                            }
                            let kv = regs[key as usize];
                            let tv = regs[target as usize];
                            let vv = regs[val as usize];
                            if let Some(id) = tv.as_heap() {
                                if id == sig_hash_id {
                                    break Some(cur_op);
                                }
                                if kv.is_small_str() {
                                    let ref_tid = match heap.get_mut(id) {
                                        Some(HeapObj::Hash(m)) => {
                                            let old = m.insert_small_key(kv, vv);
                                            if vv.is_heap() {
                                                heap.retain(vv);
                                            }
                                            if let Some(ov) = old {
                                                if ov.is_heap() {
                                                    heap.release(ov);
                                                }
                                            }
                                            continue;
                                        }
                                        Some(HeapObj::Ref(tid)) => Some(*tid),
                                        _ => None,
                                    };
                                    if let Some(tid) = ref_tid {
                                        if tid == sig_hash_id {
                                            break Some(cur_op);
                                        }
                                        let old = if let Some(HeapObj::Hash(m)) = heap.get_mut(tid) {
                                            m.insert_small_key(kv, vv)
                                        } else {
                                            break Some(cur_op);
                                        };
                                        if vv.is_heap() {
                                            heap.retain(vv);
                                        }
                                        if let Some(ov) = old {
                                            if ov.is_heap() {
                                                heap.release(ov);
                                            }
                                        }
                                        continue;
                                    }
                                } else if let Some(kid) = kv.as_heap() {
                                    if heap.resolve_hash_id(id) == Some(sig_hash_id) {
                                        break Some(cur_op);
                                    }
                                    if let Some(old) = heap.hash_set_by_str_id(id, kid, vv) {
                                        if vv.is_heap() {
                                            heap.retain(vv);
                                        }
                                        if let Some(ov) = old {
                                            if ov.is_heap() {
                                                heap.release(ov);
                                            }
                                        }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::CallMethod { dst, invocant, method, super_call: false, ctx } => {
                            if ctx != Context::List
                                && method_ic16_epoch == isa_epoch
                                && method != next_method_sym
                                && method != maybe_next_method_sym
                            {
                                let inv = regs[invocant as usize];
                                if let Some(tid) = inv.as_blessable_or_target(heap) {
                                    if let Some(pkg) = heap.blessed(tid) {
                                        let slot_idx = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
                                        let (cp, cm, hit_fid, _, hit_cid) = method_ic16[slot_idx];
                                        if cp == pkg && cm == method && hit_fid != u32::MAX && hit_cid == GcId(0) {
                                            let leaf_opt = subs[hit_fid as usize].leaf_method.or_else(|| {
                                                let (fwd_m, pass_arg1) = subs[hit_fid as usize].forward_method?;
                                                let args_ok = if pass_arg1 { list_buf.len() == 1 } else { list_buf.is_empty() };
                                                if args_ok {
                                                    let fs = ((pkg.0.wrapping_mul(31) ^ fwd_m.0) & 15) as usize;
                                                    let (fp, fm, ffid, _, fcid) = method_ic16[fs];
                                                    if fp == pkg && fm == fwd_m && ffid != u32::MAX && fcid == GcId(0) {
                                                        return subs[ffid as usize].leaf_method;
                                                    }
                                                }
                                                None
                                            });
                                            if let Some(leaf) = leaf_opt {
                                                let arg0_int = if !list_buf.is_empty() {
                                                    list_buf[0].as_inline_int()
                                                } else {
                                                    None
                                                };
                                                let leaf_len = leaf.len as usize;
                                                let executed = match heap.get_mut(tid) {
                                                    Some(HeapObj::Hash(m)) => {
                                                        let mut all_ok = true;
                                                        if leaf_len > 1 {
                                                            let mut running: [(Value, i64); 4] = [(Value::UNDEF, 0); 4];
                                                            let mut rlen = 0usize;
                                                            for li in 0..leaf_len {
                                                                let (key, d) = match leaf.ops[li] {
                                                                    LeafOp::GuardArgGtZero => {
                                                                        let Some(arg_d) = arg0_int else {
                                                                            all_ok = false;
                                                                            break;
                                                                        };
                                                                        if arg_d <= 0 {
                                                                            break;
                                                                        }
                                                                        continue;
                                                                    }
                                                                    LeafOp::HashInc { key, delta, .. } => (key, delta as i64),
                                                                    LeafOp::HashAddArg { key } => {
                                                                        let Some(arg_d) = arg0_int else {
                                                                            all_ok = false;
                                                                            break;
                                                                        };
                                                                        (key, arg_d)
                                                                    }
                                                                    LeafOp::HashAddArgOffset { key, offset } => {
                                                                        let Some(arg_d) = arg0_int else {
                                                                            all_ok = false;
                                                                            break;
                                                                        };
                                                                        let Some(d) = arg_d.checked_add(offset as i64) else {
                                                                            all_ok = false;
                                                                            break;
                                                                        };
                                                                        (key, d)
                                                                    }
                                                                    LeafOp::HashGet { .. } | LeafOp::HashGetSum { .. } => continue,
                                                                    LeafOp::ArrayInc { .. } | LeafOp::ArrayAddArg { .. } | LeafOp::ArrayGet { .. } => {
                                                                        all_ok = false;
                                                                        break;
                                                                    }
                                                                };
                                                                let (ri, cur_i) = if let Some(pos) = running[..rlen].iter().position(|&(k, _)| k == key) {
                                                                    (pos, running[pos].1)
                                                                } else {
                                                                    let init_i = match m.get_by_val(key, "") {
                                                                        Some(cur) => {
                                                                            if let Some(ii) = cur.as_inline_int() {
                                                                                ii
                                                                            } else if cur.is_undef() {
                                                                                0
                                                                            } else {
                                                                                all_ok = false;
                                                                                break;
                                                                            }
                                                                        }
                                                                        None => 0,
                                                                    };
                                                                    let pos = rlen;
                                                                    running[pos] = (key, init_i);
                                                                    rlen += 1;
                                                                    (pos, init_i)
                                                                };
                                                                let nxt = (cur_i as i128) + (d as i128);
                                                                if nxt < INT48_MIN as i128 || nxt > INT48_MAX as i128 {
                                                                    all_ok = false;
                                                                    break;
                                                                }
                                                                running[ri].1 = nxt as i64;
                                                            }
                                                        }
                                                        if !all_ok {
                                                            None
                                                        } else {
                                                            let mut out_v = Value::UNDEF;
                                                            let mut ok = true;
                                                            for li in 0..leaf_len {
                                                                match leaf.ops[li] {
                                                                    LeafOp::GuardArgGtZero => {
                                                                        let Some(arg_d) = arg0_int else {
                                                                            ok = false;
                                                                            break;
                                                                        };
                                                                        if arg_d <= 0 {
                                                                            out_v = Value::FALSE;
                                                                            break;
                                                                        }
                                                                    }
                                                                    LeafOp::HashInc { key, delta, is_post } => {
                                                                        let old_v = m.try_inc_int(key, None, delta as i64);
                                                                        if !old_v.is_undef() {
                                                                            out_v = if is_post {
                                                                                old_v
                                                                            } else {
                                                                                Value::from_i48_unchecked(old_v.as_inline_int().unwrap() + delta as i64)
                                                                            };
                                                                        } else {
                                                                            ok = false;
                                                                            break;
                                                                        }
                                                                    }
                                                                    LeafOp::HashAddArg { key } => {
                                                                        if let Some(delta) = arg0_int {
                                                                            let old_v = m.try_inc_int(key, None, delta);
                                                                            if !old_v.is_undef() {
                                                                                out_v = Value::from_i48_unchecked(old_v.as_inline_int().unwrap() + delta);
                                                                            } else {
                                                                                ok = false;
                                                                                break;
                                                                            }
                                                                        } else {
                                                                            ok = false;
                                                                            break;
                                                                        }
                                                                    }
                                                                    LeafOp::HashAddArgOffset { key, offset } => {
                                                                        if let Some(delta) = arg0_int.and_then(|a| a.checked_add(offset as i64)) {
                                                                            let old_v = m.try_inc_int(key, None, delta);
                                                                            if !old_v.is_undef() {
                                                                                out_v = Value::from_i48_unchecked(old_v.as_inline_int().unwrap() + delta);
                                                                            } else {
                                                                                ok = false;
                                                                                break;
                                                                            }
                                                                        } else {
                                                                            ok = false;
                                                                            break;
                                                                        }
                                                                    }
                                                                    LeafOp::HashGet { key } => {
                                                                        out_v = m.get_by_val(key, "").unwrap_or(Value::UNDEF);
                                                                    }
                                                                    LeafOp::HashGetSum { k1, k2 } => {
                                                                        let v1 = m.get_by_val(k1, "").and_then(|v| v.as_inline_int());
                                                                        let v2 = m.get_by_val(k2, "").and_then(|v| v.as_inline_int());
                                                                        if let (Some(i1), Some(i2)) = (v1, v2) {
                                                                            let s = (i1 as i128) + (i2 as i128);
                                                                            if (INT48_MIN as i128..=INT48_MAX as i128).contains(&s) {
                                                                                out_v = Value::from_i48_unchecked(s as i64);
                                                                            } else {
                                                                                ok = false;
                                                                                break;
                                                                            }
                                                                        } else {
                                                                            ok = false;
                                                                            break;
                                                                        }
                                                                    }
                                                                    LeafOp::ArrayInc { .. } | LeafOp::ArrayAddArg { .. } | LeafOp::ArrayGet { .. } => {
                                                                        ok = false;
                                                                        break;
                                                                    }
                                                                }
                                                            }
                                                            if ok { Some(out_v) } else { None }
                                                        }
                                                    }
                                                    Some(HeapObj::Array(arr)) => {
                                                        let mut all_ok = true;
                                                        let mut running: [(u16, i64); 4] = [(0, 0); 4];
                                                        let mut rlen = 0usize;
                                                        for li in 0..leaf_len {
                                                            match leaf.ops[li] {
                                                                LeafOp::ArrayInc { idx, delta, .. } => {
                                                                    let (ri, cur_i) = if let Some(pos) = running[..rlen].iter().position(|&(k, _)| k == idx) {
                                                                        (pos, running[pos].1)
                                                                    } else {
                                                                        let init_i = match arr.get(idx as usize).copied() {
                                                                            Some(cur) => {
                                                                                if let Some(ii) = cur.as_inline_int() {
                                                                                    ii
                                                                                } else if cur.is_undef() {
                                                                                    0
                                                                                } else {
                                                                                    all_ok = false;
                                                                                    break;
                                                                                }
                                                                            }
                                                                            None => 0,
                                                                        };
                                                                        let pos = rlen;
                                                                        running[pos] = (idx, init_i);
                                                                        rlen += 1;
                                                                        (pos, init_i)
                                                                    };
                                                                    let nxt = (cur_i as i128) + (delta as i128);
                                                                    if nxt < INT48_MIN as i128 || nxt > INT48_MAX as i128 {
                                                                        all_ok = false;
                                                                        break;
                                                                    }
                                                                    running[ri].1 = nxt as i64;
                                                                }
                                                                LeafOp::ArrayAddArg { idx } => {
                                                                    let Some(arg_d) = arg0_int else {
                                                                        all_ok = false;
                                                                        break;
                                                                    };
                                                                    let (ri, cur_i) = if let Some(pos) = running[..rlen].iter().position(|&(k, _)| k == idx) {
                                                                        (pos, running[pos].1)
                                                                    } else {
                                                                        let init_i = match arr.get(idx as usize).copied() {
                                                                            Some(cur) => {
                                                                                if let Some(ii) = cur.as_inline_int() {
                                                                                    ii
                                                                                } else if cur.is_undef() {
                                                                                    0
                                                                                } else {
                                                                                    all_ok = false;
                                                                                    break;
                                                                                }
                                                                            }
                                                                            None => 0,
                                                                        };
                                                                        let pos = rlen;
                                                                        running[pos] = (idx, init_i);
                                                                        rlen += 1;
                                                                        (pos, init_i)
                                                                    };
                                                                    let nxt = (cur_i as i128) + (arg_d as i128);
                                                                    if nxt < INT48_MIN as i128 || nxt > INT48_MAX as i128 {
                                                                        all_ok = false;
                                                                        break;
                                                                    }
                                                                    running[ri].1 = nxt as i64;
                                                                }
                                                                LeafOp::ArrayGet { .. } => {}
                                                                _ => {
                                                                    all_ok = false;
                                                                    break;
                                                                }
                                                            }
                                                        }
                                                        if !all_ok {
                                                            None
                                                        } else {
                                                            let mut out_v = Value::UNDEF;
                                                            for li in 0..leaf_len {
                                                                match leaf.ops[li] {
                                                                    LeafOp::ArrayInc { idx, delta, is_post } => {
                                                                        let ui = idx as usize;
                                                                        if ui >= arr.len() {
                                                                            arr.resize(ui + 1, Value::UNDEF);
                                                                        }
                                                                        let old = arr[ui];
                                                                        let old_i = old.as_inline_int().unwrap_or(0);
                                                                        let nxt = Value::from_i48_unchecked(old_i + delta as i64);
                                                                        arr[ui] = nxt;
                                                                        out_v = if is_post {
                                                                            if old.is_undef() { Value::ZERO } else { old }
                                                                        } else {
                                                                            nxt
                                                                        };
                                                                    }
                                                                    LeafOp::ArrayAddArg { idx } => {
                                                                        let arg_d = arg0_int.unwrap();
                                                                        let ui = idx as usize;
                                                                        if ui >= arr.len() {
                                                                            arr.resize(ui + 1, Value::UNDEF);
                                                                        }
                                                                        let old = arr[ui];
                                                                        let old_i = old.as_inline_int().unwrap_or(0);
                                                                        let nxt = Value::from_i48_unchecked(old_i + arg_d);
                                                                        arr[ui] = nxt;
                                                                        out_v = nxt;
                                                                    }
                                                                    LeafOp::ArrayGet { idx } => {
                                                                        out_v = arr.get(idx as usize).copied().unwrap_or(Value::UNDEF);
                                                                    }
                                                                    _ => unreachable!(),
                                                                }
                                                            }
                                                            Some(out_v)
                                                        }
                                                    }
                                                    _ => None,
                                                };
                                                if let Some(rv) = executed {
                                                    if rv.is_heap() {
                                                        heap.retain(rv);
                                                    }
                                                    if !list_buf.is_empty() {
                                                        for av in list_buf.drain(..) {
                                                            if av.is_heap() { heap.release(av); }
                                                        }
                                                    }
                                                    let slot = &mut regs[dst as usize];
                                                    let old_dst = *slot;
                                                    *slot = rv;
                                                    if old_dst.is_heap() {
                                                        heap.release(old_dst);
                                                    }
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Mul { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                if let Some(p) = ia.checked_mul(ib) {
                                    if (INT48_MIN..=INT48_MAX).contains(&p) {
                                        let slot = &mut regs[dst as usize];
                                        let old = *slot;
                                        *slot = Value::from_i48_unchecked(p);
                                        if old.is_heap() { heap.release(old); }
                                        continue;
                                    } else {
                                        exec_mul_bigint_inplace(regs, dst, p, heap);
                                        continue;
                                    }
                                }
                            } else if (va.is_float() || vb.is_float()) && fast_as_f64(va).is_some() && fast_as_f64(vb).is_some() {
                                let fa = fast_as_f64(va).unwrap();
                                let fb = fast_as_f64(vb).unwrap();
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = fast_num_to_val(fa * fb);
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let (Some(ia), Some(ib)) = (fast_val_as_i48(va, heap), fast_val_as_i48(vb, heap)) {
                                if let Some(p) = ia.checked_mul(ib) {
                                    if (INT48_MIN..=INT48_MAX).contains(&p) {
                                        let slot = &mut regs[dst as usize];
                                        let old = *slot;
                                        *slot = Value::from_i48_unchecked(p);
                                        if old.is_heap() { heap.release(old); }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Add { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let s = ia + ib;
                                if (INT48_MIN..=INT48_MAX).contains(&s) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(s);
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            } else if (va.is_float() || vb.is_float()) && fast_as_f64(va).is_some() && fast_as_f64(vb).is_some() {
                                let fa = fast_as_f64(va).unwrap();
                                let fb = fast_as_f64(vb).unwrap();
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = fast_num_to_val(fa + fb);
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let (Some(ia), Some(ib)) = (
                                fast_val_as_i48(va, heap),
                                fast_val_as_i48(vb, heap),
                            ) {
                                let s = ia + ib;
                                if (INT48_MIN..=INT48_MAX).contains(&s) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(s);
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::AddImm { dst, src, imm } => {
                            let va = regs[src as usize];
                            if let Some(ia) = va.as_inline_int() {
                                let s = ia + imm as i64;
                                if (INT48_MIN..=INT48_MAX).contains(&s) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(s);
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            } else if let Some(fa) = va.as_float() {
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = fast_num_to_val(fa + imm as f64);
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if va.is_heap() && exec_add_imm_bigint_inplace(regs, dst, va, imm, heap) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::Sub { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let d = ia - ib;
                                if (INT48_MIN..=INT48_MAX).contains(&d) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(d);
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            } else if (va.is_float() || vb.is_float()) && fast_as_f64(va).is_some() && fast_as_f64(vb).is_some() {
                                let fa = fast_as_f64(va).unwrap();
                                let fb = fast_as_f64(vb).unwrap();
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = fast_num_to_val(fa - fb);
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::Div { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(fa), Some(fb)) = (fast_as_f64(va), fast_as_f64(vb)) {
                                if fb != 0.0 {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = fast_num_to_val(fa / fb);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Neg { dst, src } => {
                            let va = regs[src as usize];
                            if let Some(ia) = va.as_inline_int() {
                                let n = -ia;
                                if (INT48_MIN..=INT48_MAX).contains(&n) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(n);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            } else if let Some(fa) = va.as_float() {
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = Value::from_f64(-fa);
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::BitAnd { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let r = ia & ib;
                                if (INT48_MIN..=INT48_MAX).contains(&r) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(r);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            } else if (va.is_heap() || vb.is_heap()) && exec_bitand_bigint(regs, dst, va, vb, heap) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::BitOr { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let r = ia | ib;
                                if (INT48_MIN..=INT48_MAX).contains(&r) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(r);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::BitXor { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let r = ia ^ ib;
                                if (INT48_MIN..=INT48_MAX).contains(&r) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(r);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Shr { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let r = ia.wrapping_shr(ib as u32);
                                if (INT48_MIN..=INT48_MAX).contains(&r) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(r);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Shl { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let r = ia.wrapping_shl(ib as u32);
                                if (INT48_MIN..=INT48_MAX).contains(&r) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(r);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Inc { reg } => {
                            let slot = &mut regs[reg as usize];
                            if let Some(i) = slot.as_inline_int() {
                                if i < INT48_MAX {
                                    *slot = Value::from_i48_unchecked(i + 1);
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Dec { reg } => {
                            let slot = &mut regs[reg as usize];
                            if let Some(i) = slot.as_inline_int() {
                                if i > INT48_MIN {
                                    *slot = Value::from_i48_unchecked(i - 1);
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::ForIntStep { idx, limit, step, inclusive, loop_target } => {
                            let vi = regs[idx as usize];
                            let vl = regs[limit as usize];
                            if let (Some(ii), Some(il)) = (vi.as_inline_int(), vl.as_inline_int()) {
                                let next = ii + step as i64;
                                if (INT48_MIN..=INT48_MAX).contains(&next) {
                                    regs[idx as usize] = Value::from_i48_unchecked(next);
                                    let keep = if step >= 0 {
                                        if inclusive { next <= il } else { next < il }
                                    } else if inclusive {
                                        next >= il
                                    } else {
                                        next > il
                                    };
                                    if keep {
                                        let back_ip = ip - 1;
                                        if back_ip != last_non_jit_back_ip {
                                            let jit_ran = if !disable_jit {
                                                let jit_fid = sub.id as usize;
                                                let is_rej = jit_rejected
                                                    .get(jit_fid)
                                                    .and_then(|bits| bits.get(back_ip >> 6))
                                                    .is_some_and(|w| (w & (1u64 << (back_ip & 63))) != 0);
                                                if is_rej {
                                                    false
                                                } else {
                                                    let compiled_opt = match jit_loops.get(&(jit_fid, back_ip)) {
                                                        Some(cached) => cached.as_ref(),
                                                        None => {
                                                            // Fast inline rejection of obvious non-JIT loops (OO/hash/call/regex)
                                                            // avoids faulting cold `jit.rs` code pages into RSS on non-numeric scripts.
                                                            let maybe_jit = ops[loop_target as usize..back_ip].iter().all(|o| {
                                                                !matches!(
                                                                    o,
                                                                    Op::CallMethod { .. }
                                                                        | Op::CallMethodDyn { .. }
                                                                        | Op::CallNamed { .. }
                                                                        | Op::CallValue { .. }
                                                                        | Op::HashGetConst { .. }
                                                                        | Op::HashSetConst { .. }
                                                                        | Op::HashInc { .. }
                                                                        | Op::IndexGet { is_hash: true, .. }
                                                                        | Op::IndexSet { is_hash: true, .. }
                                                                        | Op::MatchRegex { .. }
                                                                        | Op::SubstRegex { .. }
                                                                )
                                                            });
                                                            let c = if maybe_jit {
                                                                compile_and_cache_jit_loop(
                                                                    jit_loops,
                                                                    jit_fid,
                                                                    back_ip,
                                                                    ops,
                                                                    loop_target as usize,
                                                                    &sub.const_vals,
                                                                )
                                                            } else {
                                                                None
                                                            };
                                                            if c.is_none() {
                                                                if jit_fid >= jit_rejected.len() {
                                                                    jit_rejected.resize_with(jit_fid + 1, Vec::new);
                                                                }
                                                                let bits = &mut jit_rejected[jit_fid];
                                                                let w = back_ip >> 6;
                                                                if w >= bits.len() {
                                                                    bits.resize(w + 1, 0);
                                                                }
                                                                bits[w] |= 1u64 << (back_ip & 63);
                                                                last_non_jit_back_ip = back_ip;
                                                            }
                                                            c
                                                        }
                                                    };
                                                    if let Some(jit) = compiled_opt {
                                                        jit.run(
                                                            regs,
                                                            &sub.const_vals,
                                                            heap,
                                                            !has_tied_containers && !has_overloads,
                                                        )
                                                    } else {
                                                        false
                                                    }
                                                }
                                            } else {
                                                false
                                            };
                                            if jit_ran {
                                                continue;
                                            }
                                            // Portable zero-JIT fast arithmetic loop (closes GAP-15 on non-ARM64 platforms & PERLRS_NO_JIT=1)
                                            if loop_target as usize + 1 == back_ip && step != 0 {
                                                if let Op::Add { dst: ad, a: aa, b: ab } = ops[loop_target as usize] {
                                                    if (ad == aa || ad == ab) && ad != idx && ad != limit {
                                                        let other = if ad == aa { ab } else { aa };
                                                        if let Some(mut acc) = regs[ad as usize].as_inline_int() {
                                                            let step_i = step as i64;
                                                            let add_idx = other == idx;
                                                            let const_add = if !add_idx && other != ad && other != limit {
                                                                regs[other as usize].as_inline_int()
                                                            } else {
                                                                None
                                                            };
                                                            if add_idx || const_add.is_some() {
                                                                let k_add = const_add.unwrap_or(0);
                                                                let mut cur = next;
                                                                let mut acc_overflow = false;
                                                                let mut idx_overflow = false;
                                                                let mut still_running = false;
                                                                if step_i == 1 && inclusive && add_idx && cur >= 0 && il >= cur && il < INT48_MAX {
                                                                    let end = il;
                                                                    let mut acc_i = acc;
                                                                    let mut c = cur;
                                                                    while c <= end {
                                                                        let rem = (end - c + 1).min(4096);
                                                                        let chunk_end = c + rem - 1;
                                                                        let max_step = chunk_end;
                                                                        if acc_i + rem * max_step <= INT48_MAX {
                                                                            while c <= chunk_end {
                                                                                acc_i += c;
                                                                                c += 1;
                                                                            }
                                                                        } else {
                                                                            while c <= chunk_end {
                                                                                let na = acc_i + c;
                                                                                if !(INT48_MIN..=INT48_MAX).contains(&na) {
                                                                                    acc_overflow = true;
                                                                                    break;
                                                                                }
                                                                                acc_i = na;
                                                                                c += 1;
                                                                            }
                                                                            if acc_overflow {
                                                                                break;
                                                                            }
                                                                        }
                                                                    }
                                                                    acc = acc_i;
                                                                    cur = c;
                                                                } else {
                                                                    loop {
                                                                        let d = if add_idx { cur } else { k_add };
                                                                        let na = acc + d;
                                                                        if !(INT48_MIN..=INT48_MAX).contains(&na) {
                                                                            acc_overflow = true;
                                                                            break;
                                                                        }
                                                                        acc = na;
                                                                        let nc = cur + step_i;
                                                                        let still = if step_i >= 0 {
                                                                            if inclusive { nc <= il } else { nc < il }
                                                                        } else if inclusive {
                                                                            nc >= il
                                                                        } else {
                                                                            nc > il
                                                                        };
                                                                        if !(INT48_MIN..=INT48_MAX).contains(&nc) {
                                                                            cur = nc;
                                                                            idx_overflow = true;
                                                                            still_running = still;
                                                                            break;
                                                                        }
                                                                        cur = nc;
                                                                        if !still {
                                                                            break;
                                                                        }
                                                                    }
                                                                }
                                                                regs[ad as usize] = Value::from_i48_unchecked(acc);
                                                                regs[idx as usize] = if idx_overflow {
                                                                    Value::from_i64(cur, heap)
                                                                } else {
                                                                    Value::from_i48_unchecked(cur)
                                                                };
                                                                if acc_overflow || still_running {
                                                                    ip = loop_target as usize;
                                                                }
                                                                continue;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            last_non_jit_back_ip = back_ip;
                                        }
                                        ip = loop_target as usize;
                                    }
                                    if has_sig_handlers && crate::platform::has_pending_signals() {
                                        break Some(Op::Nop);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Jump { target } => {
                            let tgt = target as usize;
                            if tgt < ip {
                                if has_sig_handlers && crate::platform::has_pending_signals() {
                                    ip = tgt;
                                    break Some(Op::Nop);
                                }
                                let back_ip = ip - 1;
                                if !disable_jit && tgt < back_ip {
                                    let jit_fid = sub.id as usize;
                                    let is_rej = jit_rejected
                                        .get(jit_fid)
                                        .and_then(|bits| bits.get(back_ip >> 6))
                                        .is_some_and(|w| (w & (1u64 << (back_ip & 63))) != 0);
                                    if !is_rej {
                                        let compiled_opt = if jit_loops.is_empty() {
                                            let c = compile_and_cache_float_jit_loop(
                                                jit_loops,
                                                jit_fid,
                                                back_ip,
                                                ops,
                                                tgt,
                                                &sub.const_vals,
                                            );
                                            if c.is_none() {
                                                if jit_fid >= jit_rejected.len() {
                                                    jit_rejected.resize_with(jit_fid + 1, Vec::new);
                                                }
                                                let bits = &mut jit_rejected[jit_fid];
                                                let w = back_ip >> 6;
                                                if w >= bits.len() {
                                                    bits.resize(w + 1, 0);
                                                }
                                                bits[w] |= 1u64 << (back_ip & 63);
                                            }
                                            c
                                        } else {
                                            match jit_loops.get(&(jit_fid, back_ip)) {
                                                Some(cached) => cached.as_ref(),
                                                None => {
                                                    let c = compile_and_cache_float_jit_loop(
                                                        jit_loops,
                                                        jit_fid,
                                                        back_ip,
                                                        ops,
                                                        tgt,
                                                        &sub.const_vals,
                                                    );
                                                    if c.is_none() {
                                                        if jit_fid >= jit_rejected.len() {
                                                            jit_rejected.resize_with(jit_fid + 1, Vec::new);
                                                        }
                                                        let bits = &mut jit_rejected[jit_fid];
                                                        let w = back_ip >> 6;
                                                        if w >= bits.len() {
                                                            bits.resize(w + 1, 0);
                                                        }
                                                        bits[w] |= 1u64 << (back_ip & 63);
                                                    }
                                                    c
                                                }
                                            }
                                        };
                                        if let Some(jit) = compiled_opt {
                                            if jit.run(regs, &sub.const_vals, heap, true) {
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                            ip = tgt;
                        }
                        Op::Not { dst, src } if !has_overloads => {
                            let sv = regs[src as usize];
                            let truthy = sv.is_truthy(heap);
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = if !truthy { Value::ONE } else { Value::FALSE };
                            if old.is_heap() { heap.release(old); }
                            continue;
                        }
                        Op::IsDefined { dst, src } => {
                            let sv = regs[src as usize];
                            let d = if let Some(vid) = sv.as_heap() {
                                if let Some(HeapObj::WeakRef(tid, gen)) = heap.get(vid) {
                                    heap.is_alive_gen(*tid, *gen)
                                } else {
                                    true
                                }
                            } else {
                                sv.is_defined(heap)
                            };
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = if d { Value::ONE } else { Value::FALSE };
                            if old.is_heap() {
                                heap.release(old);
                            }
                        }
                        Op::JumpIfDefined { cond, target } => {
                            let sv = regs[cond as usize];
                            let d = if let Some(vid) = sv.as_heap() {
                                if let Some(HeapObj::WeakRef(tid, gen)) = heap.get(vid) {
                                    heap.is_alive_gen(*tid, *gen)
                                } else {
                                    true
                                }
                            } else {
                                sv.is_defined(heap)
                            };
                            if d {
                                ip = target as usize;
                            }
                        }
                        Op::JumpIfFalse { cond, target } => {
                            let v = regs[cond as usize];
                            if has_overloads && v.as_heap().is_some() {
                                break Some(cur_op);
                            }
                            let truthy = if let Some(i) = v.as_inline_int() {
                                i != 0
                            } else {
                                v.is_truthy(heap)
                            };
                            if !truthy {
                                ip = target as usize;
                            }
                        }
                        Op::JumpIfTrue { cond, target } => {
                            let v = regs[cond as usize];
                            if has_overloads && v.as_heap().is_some() {
                                break Some(cur_op);
                            }
                            let truthy = if let Some(i) = v.as_inline_int() {
                                i != 0
                            } else {
                                v.is_truthy(heap)
                            };
                            if truthy {
                                ip = target as usize;
                            }
                        }
                        Op::NewHashRef1 { dst, key_idx, val } => {
                            let kv = sub.const_str_vals[key_idx as usize];
                            if kv.is_small_str() {
                                let vv = regs[val as usize];
                                if vv.is_heap() {
                                    heap.retain(vv);
                                }
                                let rv = heap.alloc_hash_ref(PerlHash::Small {
                                    entries: [(kv, vv), (Value::UNDEF, Value::UNDEF), (Value::UNDEF, Value::UNDEF), (Value::UNDEF, Value::UNDEF)],
                                    len: 1,
                                });
                                let slot = &mut regs[dst as usize];
                                let old_dst = *slot;
                                *slot = rv;
                                if old_dst.is_heap() {
                                    heap.release(old_dst);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::NewHashRef2 { dst, k1_idx, v1, k2_idx, v2 } => {
                            let k1 = sub.const_str_vals[k1_idx as usize];
                            let k2 = sub.const_str_vals[k2_idx as usize];
                            if k1.is_small_str() && k2.is_small_str() {
                                let val2 = regs[v2 as usize];
                                if val2.is_heap() {
                                    heap.retain(val2);
                                }
                                let rv = if k1 == k2 {
                                    heap.alloc_hash_ref(PerlHash::Small {
                                        entries: [(k1, val2), (Value::UNDEF, Value::UNDEF), (Value::UNDEF, Value::UNDEF), (Value::UNDEF, Value::UNDEF)],
                                        len: 1,
                                    })
                                } else {
                                    let val1 = regs[v1 as usize];
                                    if val1.is_heap() {
                                        heap.retain(val1);
                                    }
                                    heap.alloc_hash_ref(PerlHash::Small {
                                        entries: [(k1, val1), (k2, val2), (Value::UNDEF, Value::UNDEF), (Value::UNDEF, Value::UNDEF)],
                                        len: 2,
                                    })
                                };
                                let slot = &mut regs[dst as usize];
                                let old_dst = *slot;
                                *slot = rv;
                                if old_dst.is_heap() {
                                    heap.release(old_dst);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::GetGlobalContainer { dst, sigil, pkg, name } => {
                            let mut hit_cid: Option<GcId> = None;
                            for e in container_ic4 {
                                if e.0 == sigil && e.1 == pkg && e.2 == name {
                                    hit_cid = Some(e.3);
                                    break;
                                }
                            }
                            if let Some(cid) = hit_cid {
                                // Fast peek: fuse `$GLOBAL_ARR[const]` (3 ops -> 1 direct array load, zero container rc traffic!)
                                if sigil == GlobalSigil::Array && ip + 1 < ops_len {
                                    if let (
                                        Op::LoadConst { dst: kr, idx: cidx },
                                        Op::IndexGet { dst: out_r, target: it, key: ik, is_hash: false },
                                    ) = (ops[ip], ops[ip + 1])
                                    {
                                        if it == dst && ik == kr {
                                            if let Some(idx) = sub.const_vals[cidx as usize].as_inline_int() {
                                                if idx >= 0 {
                                                    if let Some(HeapObj::Array(arr)) = heap.get(cid) {
                                                        let rv = arr.get(idx as usize).copied().unwrap_or(Value::UNDEF);
                                                        if rv.is_heap() {
                                                            heap.retain(rv);
                                                        }
                                                        let slot = &mut regs[out_r as usize];
                                                        let old_out = *slot;
                                                        *slot = rv;
                                                        if old_out.is_heap() {
                                                            heap.release(old_out);
                                                        }
                                                        ip += 2;
                                                        continue;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                let cv = Value::from_heap(cid);
                                let slot = &mut regs[dst as usize];
                                if *slot == cv {
                                    continue;
                                }
                                heap.retain_id(cid);
                                let old = *slot;
                                *slot = cv;
                                if old.is_heap() {
                                    heap.release(old);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::JumpUnlessNumCmp { cmp, a, b, target } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let ok = match cmp {
                                    0 => ia < ib,
                                    1 => ia <= ib,
                                    2 => ia > ib,
                                    3 => ia >= ib,
                                    4 => ia == ib,
                                    _ => ia != ib,
                                };
                                if !ok {
                                    ip = target as usize;
                                }
                                continue;
                            } else if let (Some(fa), Some(fb)) = (fast_as_f64(va), fast_as_f64(vb)) {
                                let ok = match cmp {
                                    0 => fa < fb,
                                    1 => fa <= fb,
                                    2 => fa > fb,
                                    3 => fa >= fb,
                                    4 => fa == fb,
                                    _ => fa != fb,
                                };
                                if !ok {
                                    ip = target as usize;
                                }
                                continue;
                            } else if let (Some(ia), Some(ib)) = (fast_val_as_i48(va, heap), fast_val_as_i48(vb, heap)) {
                                let ok = match cmp {
                                    0 => ia < ib,
                                    1 => ia <= ib,
                                    2 => ia > ib,
                                    3 => ia >= ib,
                                    4 => ia == ib,
                                    _ => ia != ib,
                                };
                                if !ok {
                                    ip = target as usize;
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::Move { dst, src } => {
                            let v = regs[src as usize];
                            if dst == src {
                                continue;
                            }
                            if v.is_heap() {
                                heap.retain(v);
                            }
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = v;
                            if old.is_heap() {
                                heap.release(old);
                                if !heap.pending_destroys.is_empty() {
                                    break Some(Op::DrainDestroys);
                                }
                            }
                            continue;
                        }
                        Op::LoadGlobal { dst, sigil: GlobalSigil::Scalar, pkg, name } => {
                            if has_tied_scalars {
                                break Some(cur_op);
                            }
                            if pkg == SymId::MAIN && name == SymId::UNDERSCORE {
                                let v = heap.cell_get(underscore_cell);
                                let slot = &mut regs[dst as usize];
                                if *slot == v {
                                    continue;
                                }
                                if v.is_heap() { heap.retain(v); }
                                let old = *slot;
                                *slot = v;
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            let cid = if scalar_ic4[0].0 == pkg && scalar_ic4[0].1 == name {
                                scalar_ic4[0].2
                            } else if scalar_ic4[1].0 == pkg && scalar_ic4[1].1 == name {
                                scalar_ic4[1].2
                            } else if scalar_ic4[2].0 == pkg && scalar_ic4[2].1 == name {
                                scalar_ic4[2].2
                            } else if scalar_ic4[3].0 == pkg && scalar_ic4[3].1 == name {
                                scalar_ic4[3].2
                            } else {
                                break Some(cur_op);
                            };
                            // Fast peek: fuse void-context `$GLOBAL++` (LoadGlobal + Inc + StoreGlobal -> 1 in-place cell inc!)
                            if ip + 1 < ops_len {
                                if let (
                                    Op::Inc { reg },
                                    Op::StoreGlobal { sigil: GlobalSigil::Scalar, pkg: sp, name: sn, src },
                                ) = (ops[ip], ops[ip + 1])
                                {
                                    if reg == dst && sp == pkg && sn == name && src == dst {
                                        if let Some(HeapObj::ScalarCell(ref mut inner)) = heap.get_mut(cid) {
                                            if let Some(i) = inner.as_inline_int() {
                                                if i < INT48_MAX {
                                                    let nv = Value::from_i48_unchecked(i + 1);
                                                    *inner = nv;
                                                    let slot = &mut regs[dst as usize];
                                                    let old = *slot;
                                                    *slot = nv;
                                                    if old.is_heap() { heap.release(old); }
                                                    ip += 2;
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            let v = heap.cell_get(cid);
                            let slot = &mut regs[dst as usize];
                            if *slot == v {
                                continue;
                            }
                            if v.is_heap() { heap.retain(v); }
                            let old = *slot;
                            *slot = v;
                            if old.is_heap() { heap.release(old); }
                            continue;
                        }
                        Op::StoreGlobal { sigil: GlobalSigil::Scalar, pkg, name, src } => {
                            if has_tied_scalars || !pos_map.is_empty() {
                                break Some(cur_op);
                            }
                            if pkg == SymId::MAIN && name == SymId::UNDERSCORE {
                                // Fast fusion for `map { { const_key => $_ } } A..B` loops
                                if ip + 3 < ops_len {
                                    if let (
                                        Op::LoadGlobal {
                                            dst: v_r,
                                            sigil: GlobalSigil::Scalar,
                                            pkg: SymId::MAIN,
                                            name: SymId::UNDERSCORE,
                                        },
                                        Op::NewHashRef1 { dst: h_r, key_idx, val },
                                        Op::ArrayPush { arr: out_arr, val: push_v },
                                        Op::ForIntStep {
                                            idx,
                                            limit,
                                            step: 1,
                                            inclusive: true,
                                            loop_target,
                                        },
                                    ) = (ops[ip], ops[ip + 1], ops[ip + 2], ops[ip + 3])
                                    {
                                        if src == idx
                                            && val == v_r
                                            && push_v == h_r
                                            && loop_target as usize == ip - 1
                                            && out_arr != idx
                                            && out_arr != limit
                                            && h_r != out_arr
                                            && v_r != out_arr
                                        {
                                            let kv = sub.const_str_vals[key_idx as usize];
                                            if kv.is_small_str() {
                                                if let (Some(cur_n), Some(lim_n)) = (
                                                    regs[idx as usize].as_inline_int(),
                                                    regs[limit as usize].as_inline_int(),
                                                ) {
                                                    if cur_n <= lim_n
                                                        && (lim_n - cur_n) < 1_000_000
                                                        && (INT48_MIN..=INT48_MAX).contains(&(lim_n + 1))
                                                    {
                                                        let av = regs[out_arr as usize];
                                                        if let Some(tid) = av.as_ref_target(heap).or_else(|| av.as_heap()) {
                                                            let count = (lim_n - cur_n + 1) as usize;
                                                            let is_arr = if let Some(HeapObj::Array(a)) = heap.get_mut(tid) {
                                                                a.reserve(count);
                                                                true
                                                            } else {
                                                                false
                                                            };
                                                            if is_arr {
                                                                for n in cur_n..=lim_n {
                                                                    let vv = Value::from_i48_unchecked(n);
                                                                    let rv = heap.alloc_hash_ref(PerlHash::Small {
                                                                        entries: [
                                                                            (kv, vv),
                                                                            (Value::UNDEF, Value::UNDEF),
                                                                            (Value::UNDEF, Value::UNDEF),
                                                                            (Value::UNDEF, Value::UNDEF),
                                                                        ],
                                                                        len: 1,
                                                                    });
                                                                    if let Some(HeapObj::Array(a)) = heap.get_mut(tid) {
                                                                        a.push(rv);
                                                                    }
                                                                }
                                                                let last_v = Value::from_i48_unchecked(lim_n);
                                                                let old_inner = if let Some(HeapObj::ScalarCell(ref mut inner)) = heap.get_mut(underscore_cell) {
                                                                    let o = *inner;
                                                                    *inner = last_v;
                                                                    o
                                                                } else {
                                                                    Value::UNDEF
                                                                };
                                                                if old_inner.is_heap() {
                                                                    heap.release(old_inner);
                                                                }
                                                                regs[idx as usize] = Value::from_i48_unchecked(lim_n + 1);
                                                                let old_h = regs[h_r as usize];
                                                                regs[h_r as usize] = Value::UNDEF;
                                                                if old_h.is_heap() {
                                                                    heap.release(old_h);
                                                                }
                                                                if v_r != h_r {
                                                                    let old_v = regs[v_r as usize];
                                                                    regs[v_r as usize] = Value::UNDEF;
                                                                    if old_v.is_heap() {
                                                                        heap.release(old_v);
                                                                    }
                                                                }
                                                                ip += 4;
                                                                continue;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                let v = regs[src as usize];
                                if !v.is_heap() {
                                    let old_inner = if let Some(HeapObj::ScalarCell(ref mut inner)) = heap.get_mut(underscore_cell) {
                                        let o = *inner;
                                        *inner = v;
                                        o
                                    } else {
                                        Value::UNDEF
                                    };
                                    if old_inner.is_heap() { heap.release(old_inner); }
                                } else {
                                    heap.cell_set(underscore_cell, v);
                                }
                                continue;
                            }
                            let cid = if scalar_ic4[0].0 == pkg && scalar_ic4[0].1 == name {
                                scalar_ic4[0].2
                            } else if scalar_ic4[1].0 == pkg && scalar_ic4[1].1 == name {
                                scalar_ic4[1].2
                            } else if scalar_ic4[2].0 == pkg && scalar_ic4[2].1 == name {
                                scalar_ic4[2].2
                            } else if scalar_ic4[3].0 == pkg && scalar_ic4[3].1 == name {
                                scalar_ic4[3].2
                            } else {
                                break Some(cur_op);
                            };
                            let v = regs[src as usize];
                            if name == SymId::WARNING_FLAG {
                                break Some(cur_op);
                            }
                            if !v.is_heap() {
                                let old_inner = if let Some(HeapObj::ScalarCell(ref mut inner)) = heap.get_mut(cid) {
                                    let o = *inner;
                                    *inner = v;
                                    o
                                } else {
                                    Value::UNDEF
                                };
                                if old_inner.is_heap() {
                                    heap.release(old_inner);
                                    if !heap.pending_destroys.is_empty() {
                                        break Some(Op::DrainDestroys);
                                    }
                                }
                            } else {
                                heap.cell_set(cid, v);
                                if !heap.pending_destroys.is_empty() {
                                    break Some(Op::DrainDestroys);
                                }
                            }
                            continue;
                        }
                        Op::Readline { dst, fh_reg: u16::MAX, ctx } if ctx != Context::List => {
                            if let Some(io_id) = argv_io_opt {
                                let mut rl_ctx = FastReadlineCtx {
                                    hot_cells: [irs_cell, underscore_cell, lineno_cell],
                                    container_ic4,
                                    ascii_str_cache,
                                    pos_map_empty: pos_map.is_empty(),
                                    has_tied_containers,
                                    cached_split_arr,
                                };
                                if let Some(next_ip) = fast_readline_argv_op(
                                    dst,
                                    io_id,
                                    sub,
                                    ip,
                                    heap,
                                    regs,
                                    &mut rl_ctx,
                                ) {
                                    ip = next_ip;
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::SplitSpaceToArray { dst_arr, src_str } => {
                            let arr_v = regs[dst_arr as usize];
                            let str_v = regs[src_str as usize];
                            if fast_split_space_to_array(heap, arr_v, str_v) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::Mod { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                if ib != 0 {
                                    let r = perl_mod_i64(ia, ib);
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(r);
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::LoadArgElem { dst, idx } => {
                            if frames[fidx].args_id.is_none() {
                                let u = idx as usize;
                                let mut v = if u < *arg_len { arg_stack[*arg_base + u] } else { Value::UNDEF };
                                if v.is_heap() {
                                    if let Some(id) = v.as_heap() {
                                        if matches!(heap.get(id), Some(HeapObj::LvalueElem { .. })) {
                                            if !has_tied_containers && !has_overloads {
                                                if let Some(dv) = fast_deref_lvalue_elem(heap, id) {
                                                    v = dv;
                                                } else {
                                                    break Some(cur_op);
                                                }
                                            } else {
                                                break Some(cur_op);
                                            }
                                        }
                                    }
                                    if v.is_heap() {
                                        heap.retain(v);
                                    }
                                }
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = v;
                                if old.is_heap() {
                                    heap.release(old);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::ShiftArg { dst } => {
                            if frames[fidx].args_id.is_none() {
                                let v = if *arg_len > 0 {
                                    let val = arg_stack[*arg_base];
                                    arg_stack[*arg_base] = Value::UNDEF;
                                    *arg_base += 1;
                                    *arg_len -= 1;
                                    val
                                } else {
                                    Value::UNDEF
                                };
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = v;
                                if old.is_heap() {
                                    heap.release(old);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::HashInc { target, key, delta, dst, is_post, want_val, .. } => {
                            if has_tied_containers || has_overloads || has_stash_hashes {
                                break Some(cur_op);
                            }
                            let kv = regs[key as usize];
                            let tv = regs[target as usize];
                            if let Some(id) = tv.as_heap() {
                                if id == sig_hash_id || heap.resolve_hash_id(id) == Some(sig_hash_id) {
                                    break Some(cur_op);
                                }
                                let old_v = if kv.is_small_str() {
                                    let ref_tid = match heap.get_mut(id) {
                                        Some(HeapObj::Hash(m)) => {
                                            let ov = m.try_inc_small_key(kv, delta as i64);
                                            if !ov.is_undef() {
                                                if want_val {
                                                    let rv = if is_post {
                                                        ov
                                                    } else {
                                                        Value::from_i48_unchecked(ov.as_inline_int().unwrap() + delta as i64)
                                                    };
                                                    let slot = &mut regs[dst as usize];
                                                    let old_dst = *slot;
                                                    *slot = rv;
                                                    if old_dst.is_heap() {
                                                        heap.release(old_dst);
                                                    }
                                                }
                                                continue;
                                            }
                                            None
                                        }
                                        Some(HeapObj::Ref(tid)) => Some(*tid),
                                        _ => None,
                                    };
                                    if let Some(tid) = ref_tid {
                                        match heap.get_mut(tid) {
                                            Some(HeapObj::Hash(m)) => m.try_inc_small_key(kv, delta as i64),
                                            _ => Value::UNDEF,
                                        }
                                    } else {
                                        Value::UNDEF
                                    }
                                } else if let Some(ki) = kv.as_inline_int() {
                                    let mut buf = [0u8; 24];
                                    let len = write_i64_at_ptr(ki, buf.as_mut_ptr());
                                    if len <= 6 {
                                        let skv = unsafe { Value::from_small_bytes_unchecked(&buf[..len]) };
                                        match heap.resolve_hash_mut(id) {
                                            Some(m) => m.try_inc_small_key(skv, delta as i64),
                                            None => Value::UNDEF,
                                        }
                                    } else if len <= 15 {
                                        let mut mk = [0u64; 2];
                                        unsafe {
                                            let p = mk.as_mut_ptr() as *mut u8;
                                            *p = (len + 1) as u8;
                                            std::ptr::copy_nonoverlapping(buf.as_ptr(), p.add(1), len);
                                        }
                                        match heap.resolve_hash_mut(id) {
                                            Some(m) => m.try_inc_med_key(mk, delta as i64),
                                            None => Value::UNDEF,
                                        }
                                    } else {
                                        Value::UNDEF
                                    }
                                } else if let Some(kid) = kv.as_heap() {
                                    heap.hash_inc_by_str_id(id, kid, delta as i64)
                                } else {
                                    Value::UNDEF
                                };
                                if !old_v.is_undef() {
                                    if want_val {
                                        let rv = if is_post {
                                            old_v
                                        } else {
                                            Value::from_i48_unchecked(old_v.as_inline_int().unwrap() + delta as i64)
                                        };
                                        let slot = &mut regs[dst as usize];
                                        let old_dst = *slot;
                                        *slot = rv;
                                        if old_dst.is_heap() {
                                            heap.release(old_dst);
                                        }
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::HashAddVal { target, key, rhs, dst, want_val } => {
                            if has_tied_containers || has_overloads || has_stash_hashes {
                                break Some(cur_op);
                            }
                            let tv = regs[target as usize];
                            let kv = regs[key as usize];
                            let rv = regs[rhs as usize];
                            if let (Some(id), Some(delta)) = (tv.as_heap(), fast_val_as_i48(rv, heap)) {
                                if id == sig_hash_id || heap.resolve_hash_id(id) == Some(sig_hash_id) {
                                    break Some(cur_op);
                                }
                                let old_v = if kv.is_small_str() {
                                    match heap.resolve_hash_mut(id) {
                                        Some(m) => m.try_inc_small_key(kv, delta),
                                        None => Value::UNDEF,
                                    }
                                } else if let Some(ki) = kv.as_inline_int() {
                                    let mut buf = [0u8; 24];
                                    let len = write_i64_at_ptr(ki, buf.as_mut_ptr());
                                    if len <= 6 {
                                        let skv = unsafe { Value::from_small_bytes_unchecked(&buf[..len]) };
                                        match heap.resolve_hash_mut(id) {
                                            Some(m) => m.try_inc_small_key(skv, delta),
                                            None => Value::UNDEF,
                                        }
                                    } else if len <= 15 {
                                        let mut mk = [0u64; 2];
                                        unsafe {
                                            let p = mk.as_mut_ptr() as *mut u8;
                                            *p = (len + 1) as u8;
                                            std::ptr::copy_nonoverlapping(buf.as_ptr(), p.add(1), len);
                                        }
                                        match heap.resolve_hash_mut(id) {
                                            Some(m) => m.try_inc_med_key(mk, delta),
                                            None => Value::UNDEF,
                                        }
                                    } else {
                                        Value::UNDEF
                                    }
                                } else if let Some(kid) = kv.as_heap() {
                                    heap.hash_inc_by_str_id(id, kid, delta)
                                } else {
                                    Value::UNDEF
                                };
                                if !old_v.is_undef() {
                                    if want_val {
                                        let nv = Value::from_i48_unchecked(old_v.as_inline_int().unwrap() + delta);
                                        let slot = &mut regs[dst as usize];
                                        let old_dst = *slot;
                                        *slot = nv;
                                        if old_dst.is_heap() {
                                            heap.release(old_dst);
                                        }
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::HashIncConcatConst { target, str_idx, src, delta, dst, is_post, want_val, is_suffix, .. } => {
                            let tv = regs[target as usize];
                            let vb = regs[src as usize];
                            if let (Some(id), Some(ib)) = (tv.as_heap(), vb.as_inline_int()) {
                                let old_v = if !is_suffix && ib >= 0 {
                                    if let Some((sb, sl)) = sub.const_str_vals[str_idx as usize].as_small_str() {
                                        if let Some(kv) = fmt_prefix_num_sstr(&sb[..sl], ib as usize) {
                                            match heap.resolve_hash_mut(id) {
                                                Some(m) => m.try_inc_small_key(kv, delta as i64),
                                                None => Value::UNDEF,
                                            }
                                        } else {
                                            heap_hash_inc_affix_le15(heap, id, &sb[..sl], ib, false, delta as i64)
                                        }
                                    } else {
                                        let pb = sub.const_strs[str_idx as usize].as_bytes();
                                        if pb.len() <= 15 {
                                            heap_hash_inc_affix_le15(heap, id, pb, ib, false, delta as i64)
                                        } else {
                                            heap_hash_inc_affix_gt15(heap, id, pb, ib, false, delta as i64)
                                        }
                                    }
                                } else {
                                    let pb = sub.const_strs[str_idx as usize].as_bytes();
                                    if pb.len() <= 15 {
                                        heap_hash_inc_affix_le15(heap, id, pb, ib, is_suffix, delta as i64)
                                    } else {
                                        heap_hash_inc_affix_gt15(heap, id, pb, ib, is_suffix, delta as i64)
                                    }
                                };
                                if !old_v.is_undef() {
                                    if want_val {
                                        let rv = if is_post {
                                            old_v
                                        } else {
                                            Value::from_i48_unchecked(old_v.as_inline_int().unwrap() + delta as i64)
                                        };
                                        let slot = &mut regs[dst as usize];
                                        let old_dst = *slot;
                                        *slot = rv;
                                        if old_dst.is_heap() {
                                            heap.release(old_dst);
                                        }
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::HashIncConcat2 { target, a, sep_idx, b, delta, dst, is_post, want_val, .. } => {
                            let tv = regs[target as usize];
                            if let Some(id) = tv.as_heap() {
                                let va = regs[a as usize];
                                let vb = regs[b as usize];
                                let sep: &[u8] = if sep_idx == u16::MAX {
                                    &[]
                                } else {
                                    sub.const_strs[sep_idx as usize].as_bytes()
                                };
                                let old_v = heap_hash_inc_concat2(heap, id, va, sep, vb, delta as i64);
                                if !old_v.is_undef() {
                                    if want_val {
                                        let rv = if is_post {
                                            old_v
                                        } else {
                                            Value::from_i48_unchecked(old_v.as_inline_int().unwrap() + delta as i64)
                                        };
                                        let slot = &mut regs[dst as usize];
                                        let old_dst = *slot;
                                        *slot = rv;
                                        if old_dst.is_heap() {
                                            heap.release(old_dst);
                                        }
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::StrEq { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if has_overloads && (va.as_heap().is_some() || vb.as_heap().is_some()) {
                                break Some(cur_op);
                            }
                            let eq_opt = if va.is_small_str() && vb.is_small_str() {
                                Some(va == vb)
                            } else if let (Some(ida), Some(idb)) = (va.as_heap(), vb.as_heap()) {
                                match (heap.get(ida), heap.get(idb)) {
                                    (Some(HeapObj::Str(sa)), Some(HeapObj::Str(sb))) => Some(sa.as_bytes() == sb.as_bytes()),
                                    _ => None,
                                }
                            } else if let (Some((ab, al)), Some(idb)) = (va.as_small_str(), vb.as_heap()) {
                                match heap.get(idb) {
                                    Some(HeapObj::Str(sb)) => Some(sb.as_bytes() == &ab[..al]),
                                    _ => None,
                                }
                            } else if let (Some(ida), Some((bb, bl))) = (va.as_heap(), vb.as_small_str()) {
                                match heap.get(ida) {
                                    Some(HeapObj::Str(sa)) => Some(sa.as_bytes() == &bb[..bl]),
                                    _ => None,
                                }
                            } else {
                                None
                            };
                            if let Some(eq) = eq_opt {
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = if eq { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::StrNe { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if has_overloads && (va.as_heap().is_some() || vb.as_heap().is_some()) {
                                break Some(cur_op);
                            }
                            let ne_opt = if va.is_small_str() && vb.is_small_str() {
                                Some(va != vb)
                            } else if let (Some(ida), Some(idb)) = (va.as_heap(), vb.as_heap()) {
                                match (heap.get(ida), heap.get(idb)) {
                                    (Some(HeapObj::Str(sa)), Some(HeapObj::Str(sb))) => Some(sa.as_bytes() != sb.as_bytes()),
                                    _ => None,
                                }
                            } else if let (Some((ab, al)), Some(idb)) = (va.as_small_str(), vb.as_heap()) {
                                match heap.get(idb) {
                                    Some(HeapObj::Str(sb)) => Some(sb.as_bytes() != &ab[..al]),
                                    _ => None,
                                }
                            } else if let (Some(ida), Some((bb, bl))) = (va.as_heap(), vb.as_small_str()) {
                                match heap.get(ida) {
                                    Some(HeapObj::Str(sa)) => Some(sa.as_bytes() != &bb[..bl]),
                                    _ => None,
                                }
                            } else {
                                None
                            };
                            if let Some(ne) = ne_opt {
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = if ne { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::AppendStr { dst, src } => {
                            if has_overloads {
                                break Some(cur_op);
                            }
                            let vd = regs[dst as usize];
                            let vs = regs[src as usize];
                            if dst != src {
                                if let Some(ib) = vs.as_inline_int() {
                                    if ib >= 0 {
                                        if let Some((db, dl)) = vd.as_small_str() {
                                            if let Some(nv) = fmt_prefix_num_sstr(&db[..dl], ib as usize) {
                                                regs[dst as usize] = nv;
                                                continue;
                                            }
                                        }
                                    }
                                }
                                if let Some(did) = vd.as_heap() {
                                    if heap.rc_of(did) == 1 && matches!(heap.get(did), Some(HeapObj::Str(_))) {
                                        let mut sbuf = [0u8; 64];
                                        if let Some(len_s) = write_val_fast(vs, heap, &mut sbuf) {
                                            let tail = unsafe { std::str::from_utf8_unchecked(&sbuf[..len_s]) };
                                            if let Some(HeapObj::Str(ref mut ds)) = heap.get_mut(did) {
                                                *ascii_str_cache = None;
                                                ds.push_str(tail);
                                                continue;
                                            }
                                        }
                                    }
                                }
                                let mut stack = [0u8; 64];
                                if let Some(len_a) = write_val_fast(vd, heap, &mut stack) {
                                    if let Some(len_b) = write_val_fast(vs, heap, &mut stack[len_a..]) {
                                        let s = unsafe { std::str::from_utf8_unchecked(&stack[..len_a + len_b]) };
                                        let nv = heap.alloc_str_val(s);
                                        let slot = &mut regs[dst as usize];
                                        let old = *slot;
                                        *slot = nv;
                                        if old.is_heap() { heap.release(old); }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::SplitLitToArray { dst_arr, src_str, sep_idx } => {
                            let arr_v = regs[dst_arr as usize];
                            let str_v = regs[src_str as usize];
                            let sep = sub.const_strs[sep_idx as usize].as_bytes();
                            if fast_split_lit_to_array(heap, ascii_str_cache, arr_v, str_v, sep) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::IndexExists { dst, target, key, is_hash: true } => {
                            if has_tied_containers || has_overloads || has_stash_hashes {
                                break Some(cur_op);
                            }
                            let tv = regs[target as usize];
                            let kv = regs[key as usize];
                            if let Some(tid) = tv.as_ref_target(heap).or_else(|| tv.as_heap()) {
                                let exists_opt = if let Some(HeapObj::Hash(m)) = heap.get(tid) {
                                    if kv.is_small_str() {
                                        Some(m.get_by_val(kv, "").is_some())
                                    } else if let Some(kid) = kv.as_heap() {
                                        if let Some(HeapObj::Str(s)) = heap.get(kid) {
                                            Some(m.contains_key(s))
                                        } else {
                                            None
                                        }
                                    } else if let Some(i) = kv.as_inline_int() {
                                        let mut ibuf = [0u8; 24];
                                        let n = write_i64_at_ptr(i, ibuf.as_mut_ptr());
                                        let s = unsafe { std::str::from_utf8_unchecked(&ibuf[..n]) };
                                        Some(m.contains_key(s))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };
                                if let Some(exists) = exists_opt {
                                    let nv = if exists {
                                        Value::ONE
                                    } else {
                                        Value::from_small_str("").unwrap()
                                    };
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = nv;
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::MatchRegex { dst, target, rx_idx, negated, ctx }
                            if ctx != Context::List && !vm_uses_match_vars && !has_overloads =>
                        {
                            if let Some(Some(rx)) = sub.regexes.get(rx_idx as usize) {
                                if !rx.flags.global && !rx.flags.keep_pos {
                                    if let RegexBackend::Literal(finder) = &rx.backend {
                                        let tv = regs[target as usize];
                                        let hit_opt = if let Some(id) = tv.as_heap() {
                                            match heap.get(id) {
                                                Some(HeapObj::Str(s)) => Some(finder.find(s.as_bytes()).is_some()),
                                                _ => None,
                                            }
                                        } else if let Some((b, l)) = tv.as_small_str() {
                                            Some(finder.find(&b[..l]).is_some())
                                        } else {
                                            None
                                        };
                                        if let Some(hit) = hit_opt {
                                            if hit {
                                                last_captures.clear();
                                            }
                                            let slot = &mut regs[dst as usize];
                                            let old = *slot;
                                            *slot = Value::from_bool(hit ^ negated);
                                            if old.is_heap() {
                                                heap.release(old);
                                            }
                                            continue;
                                        }
                                    } else if let RegexBackend::SignedInt {
                                        allow_minus,
                                        allow_trailing_nl,
                                        ..
                                    } = &rx.backend
                                    {
                                        let tv = regs[target as usize];
                                        let hit_opt = if let Some(n) = tv.as_inline_int() {
                                            Some(*allow_minus || n >= 0)
                                        } else if let Some((b, l)) = tv.as_small_str() {
                                            let slice = &b[..l];
                                            if slice.is_ascii() || rx.flags.is_ascii_aa() {
                                                Some(
                                                    crate::regex_engine::match_signed_int_bytes(
                                                        slice,
                                                        *allow_minus,
                                                        *allow_trailing_nl,
                                                    )
                                                    .is_some(),
                                                )
                                            } else {
                                                None
                                            }
                                        } else if let Some(id) = tv.as_heap() {
                                            match heap.get(id) {
                                                Some(HeapObj::Str(s))
                                                    if s.is_ascii() || rx.flags.is_ascii_aa() =>
                                                {
                                                    Some(
                                                        crate::regex_engine::match_signed_int_bytes(
                                                            s.as_bytes(),
                                                            *allow_minus,
                                                            *allow_trailing_nl,
                                                        )
                                                        .is_some(),
                                                    )
                                                }
                                                _ => None,
                                            }
                                        } else {
                                            None
                                        };
                                        if let Some(hit) = hit_opt {
                                            if hit {
                                                last_captures.clear();
                                            }
                                            let slot = &mut regs[dst as usize];
                                            let old = *slot;
                                            *slot = Value::from_bool(hit ^ negated);
                                            if old.is_heap() {
                                                heap.release(old);
                                            }
                                            continue;
                                        }
                                    }
                                }
                                let prev_op = if ip >= 2 { Some(ops[ip - 2]) } else { None };
                                if let Some(res) = fast_match_regex_op(
                                    rx,
                                    target,
                                    negated,
                                    prev_op,
                                    regs,
                                    frames[fidx].base_reg,
                                    &frames[fidx].upvalues,
                                    scalar_ic4,
                                    heap,
                                    pos_map,
                                    last_match_pos,
                                    last_captures,
                                    ascii_str_cache,
                                    bytes_capture_locs,
                                ) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = res;
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::MatchRegexDyn { dst, target, pat_reg, flags_str, negated, ctx }
                            if ctx != Context::List
                                && !vm_uses_match_vars
                                && !has_overloads =>
                        {
                            if let Some(res) = fast_match_regex_dyn_op(
                                sub,
                                flags_str,
                                pat_reg,
                                target,
                                negated,
                                if ip >= 2 { Some(ops[ip - 2]) } else { None },
                                regs,
                                frames[fidx].base_reg,
                                &frames[fidx].upvalues,
                                scalar_ic4,
                                heap,
                                pos_map,
                                last_match_pos,
                                last_captures,
                                ascii_str_cache,
                                bytes_capture_locs,
                            ) {
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = res;
                                if old.is_heap() {
                                    heap.release(old);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::Concat { dst, a, b } => {
                            if has_overloads {
                                break Some(cur_op);
                            }
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            // Zero-copy in-place append: `$s .= $short` when `dst == a` and `rc == 1`!
                            if dst == a {
                                if let Some((bb, bl)) = vb.as_small_str() {
                                    if let Some(aid) = va.as_heap() {
                                        if heap.rc_of(aid) == 1 {
                                            if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(aid) {
                                                *ascii_str_cache = None;
                                                let old_cap = s.capacity();
                                                s.push_str(unsafe { std::str::from_utf8_unchecked(&bb[..bl]) });
                                                let new_cap = s.capacity();
                                                if new_cap != old_cap {
                                                    heap.update_str_bytes(old_cap, new_cap);
                                                }
                                                continue;
                                            }
                                        }
                                    }
                                }
                            }
                            // Ultra-fast path: (0..=5-byte TAG_SSTR) . (non-negative inline int) -> packed <= 6-byte TAG_SSTR using D2!
                            if let Some(ib) = vb.as_inline_int() {
                                if ib >= 0 {
                                    if let Some((ab, al)) = va.as_small_str() {
                                        if let Some(nv) = fmt_prefix_num_sstr(&ab[..al], ib as usize) {
                                            let slot = &mut regs[dst as usize];
                                            let old = *slot;
                                            *slot = nv;
                                            if old.is_heap() {
                                                heap.release(old);
                                            }
                                            continue;
                                        }
                                    }
                                }
                            }
                            if (va.is_undef() || vb.is_undef())
                                && ((frames[fidx].warnings_mask & warn_flags::UNINITIALIZED) != 0 || warn_flag_on)
                            {
                                break Some(cur_op);
                            }
                            let mut stack = [0u8; 64];
                            if let Some(len_a) = write_val_fast(va, heap, &mut stack) {
                                if let Some(len_b) = write_val_fast(vb, heap, &mut stack[len_a..]) {
                                    let total = len_a + len_b;
                                    let s = unsafe { std::str::from_utf8_unchecked(&stack[..total]) };
                                    if total > 6 && dst != b {
                                        if let Some(did) = regs[dst as usize].as_heap() {
                                            if heap.rc_of(did) == 1 {
                                                if let Some(HeapObj::Str(ref mut ds)) = heap.get_mut(did) {
                                                    *ascii_str_cache = None;
                                                    if dst == a {
                                                        ds.push_str(unsafe { std::str::from_utf8_unchecked(&stack[len_a..total]) });
                                                    } else {
                                                        ds.clear();
                                                        ds.push_str(s);
                                                    }
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                    let nv = heap.alloc_str_val(s);
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = nv;
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::ConcatConst { dst, str_idx, src, is_suffix } => {
                            if has_overloads {
                                break Some(cur_op);
                            }
                            let vb = regs[src as usize];
                            if let Some(ib) = vb.as_inline_int() {
                                if !is_suffix && ib >= 0 {
                                    if let Some((sb, sl)) = sub.const_str_vals[str_idx as usize].as_small_str() {
                                        if let Some(nv) = fmt_prefix_num_sstr(&sb[..sl], ib as usize) {
                                            let slot = &mut regs[dst as usize];
                                            let old = *slot;
                                            *slot = nv;
                                            if old.is_heap() {
                                                heap.release(old);
                                            }
                                            continue;
                                        }
                                    }
                                }
                                let affix = sub.const_strs[str_idx as usize].as_bytes();
                                if dst != src {
                                    if let Some(did) = regs[dst as usize].as_heap() {
                                        if heap.rc_of(did) == 1 {
                                            if let Some(HeapObj::Str(ref mut ds)) = heap.get_mut(did) {
                                                *ascii_str_cache = None;
                                                let plen = affix.len();
                                                let v = unsafe { ds.as_mut_vec() };
                                                let need = plen + 21;
                                                if v.capacity() < need {
                                                    v.reserve(need - v.len());
                                                }
                                                unsafe {
                                                    let ptr = v.as_mut_ptr();
                                                    let total = if is_suffix {
                                                        let dl = write_i64_at_ptr(ib, ptr);
                                                        if plen <= 24 {
                                                            crate::gc::copy_short_bytes_le24(affix.as_ptr(), ptr.add(dl), plen);
                                                        } else {
                                                            std::ptr::copy_nonoverlapping(affix.as_ptr(), ptr.add(dl), plen);
                                                        }
                                                        dl + plen
                                                    } else {
                                                        if plen <= 24 {
                                                            crate::gc::copy_short_bytes_le24(affix.as_ptr(), ptr, plen);
                                                        } else {
                                                            std::ptr::copy_nonoverlapping(affix.as_ptr(), ptr, plen);
                                                        }
                                                        let dl = write_i64_at_ptr(ib, ptr.add(plen));
                                                        plen + dl
                                                    };
                                                    v.set_len(total);
                                                }
                                                continue;
                                            }
                                        }
                                    }
                                }
                                let nv = alloc_concat_const_str_i64(heap, affix, ib, is_suffix);
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = nv;
                                if old.is_heap() {
                                    heap.release(old);
                                }
                                continue;
                            }
                            if vb.is_undef()
                                && ((frames[fidx].warnings_mask & warn_flags::UNINITIALIZED) != 0 || warn_flag_on)
                            {
                                break Some(cur_op);
                            }
                            break Some(cur_op);
                        }
                        Op::AppendConcatRange { dst, start, count } if !has_overloads => {
                            let s = start as usize;
                            let c = count as usize;
                            let dst_v = regs[dst as usize];
                            if (frames[fidx].warnings_mask & warn_flags::UNINITIALIZED) != 0 || warn_flag_on {
                                if dst_v.is_undef() || regs[s..s + c].iter().any(|v| v.is_undef()) {
                                    break Some(cur_op);
                                }
                            }
                            if let Some(did) = dst_v.as_heap() {
                                if heap.rc_of(did) == 1 {
                                    let mut stack = [0u8; 1024];
                                    let mut total = 0usize;
                                    let mut ok = true;
                                    for i in 0..c {
                                        let v = regs[s + i];
                                        if let Some(n) = write_val_fast(v, heap, &mut stack[total..]) {
                                            total += n;
                                        } else {
                                            ok = false;
                                            break;
                                        }
                                    }
                                    if ok {
                                        let out_str = unsafe { std::str::from_utf8_unchecked(&stack[..total]) };
                                        let cap_change = if let Some(HeapObj::Str(ref mut ds)) = heap.get_mut(did) {
                                            *ascii_str_cache = None;
                                            let old_cap = ds.capacity();
                                            ds.push_str(out_str);
                                            Some((old_cap, ds.capacity()))
                                        } else {
                                            None
                                        };
                                        if let Some((old_cap, new_cap)) = cap_change {
                                            heap.update_str_bytes(old_cap, new_cap);
                                            continue;
                                        }
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::ConcatRange { dst, start, count, is_bytes: false } if !has_overloads => {
                            let s = start as usize;
                            let c = count as usize;
                            if (frames[fidx].warnings_mask & warn_flags::UNINITIALIZED) != 0 || warn_flag_on {
                                if regs[s..s + c].iter().any(|v| v.is_undef()) {
                                    break Some(cur_op);
                                }
                            }
                            let mut stack = [0u8; 1024];
                            let mut total = 0usize;
                            let mut ok = true;
                            for i in 0..c {
                                let v = regs[s + i];
                                if let Some(n) = write_val_fast(v, heap, &mut stack[total..]) {
                                    total += n;
                                } else {
                                    ok = false;
                                    break;
                                }
                            }
                            if ok {
                                let out_str = unsafe { std::str::from_utf8_unchecked(&stack[..total]) };
                                if total > 6 && !(dst as usize >= s && (dst as usize) < s + c) {
                                    if let Some(did) = regs[dst as usize].as_heap() {
                                        if heap.rc_of(did) == 1 {
                                            let cap_change = if let Some(HeapObj::Str(ref mut ds)) = heap.get_mut(did) {
                                                *ascii_str_cache = None;
                                                let old_cap = ds.capacity();
                                                ds.clear();
                                                ds.push_str(out_str);
                                                Some((old_cap, ds.capacity()))
                                            } else {
                                                None
                                            };
                                            if let Some((old_cap, new_cap)) = cap_change {
                                                heap.update_str_bytes(old_cap, new_cap);
                                                continue;
                                            }
                                        }
                                    }
                                }
                                let nv = heap.alloc_str_val(out_str);
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = nv;
                                if old.is_heap() {
                                    heap.release(old);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst: _, id, fh_reg: u16::MAX, ctx: Context::Void }
                            if id == BuiltinId::Substr as u16
                                && list_buf.len() == 4
                                && !has_overloads
                                && !has_tied_scalars
                                && pos_map.is_empty() =>
                        {
                            if try_fast_substr_void_4arg(heap, list_buf, &sub.const_str_vals, ascii_str_cache) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Substr as u16
                                && ctx != Context::List
                                && list_buf.len() == 3
                                && !has_overloads
                                && !has_tied_scalars =>
                        {
                            if let Some(sv) = try_fast_substr_3arg_fast(heap, list_buf, ascii_str_cache) {
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = sv;
                                if old.is_heap() {
                                    heap.release(old);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Vec as u16
                                && ctx != Context::List
                                && list_buf.len() == 3
                                && !has_overloads
                                && !has_tied_scalars =>
                        {
                            let a0 = list_buf[0];
                            let off_opt = list_buf[1].as_inline_int();
                            let bits_opt = list_buf[2].as_inline_int();
                            if let (Some(off_i), Some(bits_i)) = (off_opt, bits_opt) {
                                if off_i >= 0 && matches!(bits_i, 1 | 2 | 4 | 8) {
                                    let res_opt = if let Some((b, l)) = a0.as_small_str() {
                                        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                                        Some(crate::builtins::perl_vec_get(s, off_i as usize, bits_i as usize))
                                    } else if let Some(sid) = a0.as_heap() {
                                        match heap.get(sid) {
                                            Some(HeapObj::Str(s)) => {
                                                Some(crate::builtins::perl_vec_get(s, off_i as usize, bits_i as usize))
                                            }
                                            _ => None,
                                        }
                                    } else {
                                        None
                                    };
                                    if let Some(res) = res_opt {
                                        list_buf.clear();
                                        if a0.is_heap() { heap.release(a0); }
                                        let slot = &mut regs[dst as usize];
                                        let old = *slot;
                                        *slot = Value::from_i48_unchecked(res as i64);
                                        if old.is_heap() { heap.release(old); }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Length as u16
                                && ctx != Context::List
                                && list_buf.len() == 1
                                && !has_overloads
                                && !has_tied_scalars =>
                        {
                            let a0 = list_buf[0];
                            let len_opt = if let Some((b, l)) = a0.as_small_str() {
                                let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                                if s.is_ascii() { Some(l) } else { Some(s.chars().count()) }
                            } else if let Some(sid) = a0.as_heap() {
                                if heap.str_is_ascii(sid) == Some(true) {
                                    match heap.get(sid) {
                                        Some(HeapObj::Str(s)) => Some(s.len()),
                                        _ => None,
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            if let Some(len) = len_opt {
                                list_buf.clear();
                                if a0.is_heap() { heap.release(a0); }
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = Value::from_i48_unchecked(len as i64);
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Index as u16
                                && ctx != Context::List
                                && (list_buf.len() == 2 || list_buf.len() == 3)
                                && !has_overloads
                                && !has_tied_scalars =>
                        {
                            let a0 = list_buf[0];
                            let a1 = list_buf[1];
                            let pos_opt = if list_buf.len() == 3 {
                                list_buf[2].as_inline_int()
                            } else {
                                Some(0)
                            };
                            if let Some(pos_i) = pos_opt {
                                let pos = pos_i.max(0) as usize;
                                let hay_ascii_ok = if let Some((b, l)) = a0.as_small_str() {
                                    b[..l].is_ascii()
                                } else if let Some(sid) = a0.as_heap() {
                                    heap.str_is_ascii(sid) == Some(true)
                                } else {
                                    false
                                };
                                if hay_ascii_ok {
                                    let found_opt: Option<i64> = (|| {
                                        let hay_sb;
                                        let hay: &str = if let Some((b, l)) = a0.as_small_str() {
                                            hay_sb = b;
                                            unsafe { std::str::from_utf8_unchecked(&hay_sb[..l]) }
                                        } else if let Some(sid) = a0.as_heap() {
                                            match heap.get(sid) {
                                                Some(HeapObj::Str(s)) => s.as_str(),
                                                _ => return None,
                                            }
                                        } else {
                                            return None;
                                        };
                                        let ndl_sb;
                                        let needle: &str = if let Some((b, l)) = a1.as_small_str() {
                                            ndl_sb = b;
                                            unsafe { std::str::from_utf8_unchecked(&ndl_sb[..l]) }
                                        } else if let Some(sid) = a1.as_heap() {
                                            match heap.get(sid) {
                                                Some(HeapObj::Str(s)) => s.as_str(),
                                                _ => return None,
                                            }
                                        } else {
                                            return None;
                                        };
                                        let bp = pos.min(hay.len());
                                        Some(match hay[bp..].find(needle) {
                                            Some(rel) => (bp + rel) as i64,
                                            None => -1,
                                        })
                                    })();
                                    if let Some(res) = found_opt {
                                        list_buf.clear();
                                        if a0.is_heap() { heap.release(a0); }
                                        if a1.is_heap() { heap.release(a1); }
                                        let slot = &mut regs[dst as usize];
                                        let old = *slot;
                                        *slot = Value::from_i48_unchecked(res);
                                        if old.is_heap() { heap.release(old); }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Substr as u16
                                && ctx != Context::List
                                && (list_buf.len() == 2 || list_buf.len() == 3)
                                && !has_overloads
                                && !has_tied_scalars =>
                        {
                            let a0 = list_buf[0];
                            let off_opt = list_buf[1].as_inline_int();
                            let len_opt = if list_buf.len() == 3 {
                                list_buf[2].as_inline_int()
                            } else {
                                Some(i64::MAX)
                            };
                            if let (Some(off_i), Some(len_i)) = (off_opt, len_opt) {
                                if off_i >= 0 && len_i >= 0 {
                                    let off = off_i as usize;
                                    let req_len = len_i as usize;
                                    let res_val_opt: Option<Value> = if let Some((b, l)) = a0.as_small_str() {
                                        if b[..l].is_ascii() && off <= l {
                                            let end = off.saturating_add(req_len).min(l);
                                            let sub_s = unsafe { std::str::from_utf8_unchecked(&b[off..end]) };
                                            Value::from_small_str(sub_s)
                                        } else {
                                            None
                                        }
                                    } else if let Some(sid) = a0.as_heap() {
                                        if heap.str_is_ascii(sid) == Some(true) {
                                            let slice_bounds = match heap.get(sid) {
                                                Some(HeapObj::Str(s)) if off <= s.len() => {
                                                    let end = off.saturating_add(req_len).min(s.len());
                                                    let n = end - off;
                                                    if n <= 6 {
                                                        let sub_s = unsafe { std::str::from_utf8_unchecked(&s.as_bytes()[off..end]) };
                                                        Some((Value::from_small_str(sub_s), 0, 0))
                                                    } else {
                                                        Some((None, off, end))
                                                    }
                                                }
                                                _ => None,
                                            };
                                            match slice_bounds {
                                                Some((Some(sv), _, _)) => Some(sv),
                                                Some((None, start, end)) => {
                                                    let owned = match heap.get(sid) {
                                                        Some(HeapObj::Str(s)) => s[start..end].to_string(),
                                                        _ => unreachable!(),
                                                    };
                                                    Some(heap.alloc_str(owned))
                                                }
                                                None => None,
                                            }
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    };
                                    if let Some(nv) = res_val_opt {
                                        list_buf.clear();
                                        if a0.is_heap() { heap.release(a0); }
                                        let slot = &mut regs[dst as usize];
                                        let old = *slot;
                                        *slot = nv;
                                        if old.is_heap() { heap.release(old); }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Lc as u16
                                && ctx != Context::List
                                && list_buf.len() == 1
                                && !has_overloads
                                && !has_tied_scalars =>
                        {
                            let a0 = list_buf[0];
                            let ascii_opt = if let Some((b, l)) = a0.as_small_str() {
                                if b[..l].is_ascii() { Some(l) } else { None }
                            } else if let Some(sid) = a0.as_heap() {
                                if heap.str_is_ascii(sid) == Some(true) {
                                    match heap.get(sid) {
                                        Some(HeapObj::Str(s)) => Some(s.len()),
                                        _ => None,
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            if let Some(slen) = ascii_opt {
                                if slen <= 256 {
                                    let mut buf = [0u8; 256];
                                    if let Some((b, l)) = a0.as_small_str() {
                                        for i in 0..l {
                                            buf[i] = b[i].to_ascii_lowercase();
                                        }
                                    } else if let Some(sid) = a0.as_heap() {
                                        if let Some(HeapObj::Str(s)) = heap.get(sid) {
                                            for (i, &ch) in s.as_bytes().iter().enumerate() {
                                                buf[i] = ch.to_ascii_lowercase();
                                            }
                                        }
                                    }
                                    let out_s = unsafe { std::str::from_utf8_unchecked(&buf[..slen]) };
                                    let nv = heap.alloc_str_val(out_s);
                                    list_buf.clear();
                                    if a0.is_heap() { heap.release(a0); }
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = nv;
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        #[cfg(all(unix, not(target_arch = "wasm32")))]
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Syswrite as u16
                                && ctx != Context::List
                                && list_buf.len() == 2
                                && !has_overloads
                                && !has_tied_scalars =>
                        {
                            let fh_arg = list_buf[0];
                            let sv = list_buf[1];
                            let fd_opt = fh_arg
                                .as_ref_target(heap)
                                .or_else(|| fh_arg.as_heap())
                                .and_then(|gid| match heap.get(gid)? {
                                    HeapObj::Io(io) => match &io.inner {
                                        crate::gc::IoInner::TcpStream(_)
                                        | crate::gc::IoInner::UnixStream(_)
                                        | crate::gc::IoInner::File(_)
                                        | crate::gc::IoInner::RawFd { writable: true, .. } => io.fileno(),
                                        _ => None,
                                    },
                                    _ => None,
                                });
                            if let (Some(fd), Some(sid)) = (fd_opt, sv.as_heap()) {
                                if let Some(enc) = heap.str_encoding_state(sid) {
                                    if enc == 1 || enc == 2 {
                                        let write_res = match heap.get(sid) {
                                            Some(HeapObj::Str(s)) => Some(crate::platform::os_write_fd(fd, s.as_bytes())),
                                            _ => None,
                                        };
                                        if let Some(Ok(n)) = write_res {
                                            list_buf.clear();
                                            if fh_arg.is_heap() { heap.release(fh_arg); }
                                            if sv.is_heap() { heap.release(sv); }
                                            let slot = &mut regs[dst as usize];
                                            let old = *slot;
                                            *slot = Value::from_i48_unchecked(n as i64);
                                            if old.is_heap() { heap.release(old); }
                                            continue;
                                        }
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Ref as u16
                                && ctx != Context::List
                                && list_buf.len() == 1 =>
                        {
                            let a0 = list_buf[0];
                            let res_opt = if let Some(target) = a0.as_blessable_or_target(heap) {
                                if heap.blessed(target).is_none() {
                                    Value::from_small_str(heap.reftype_str(target))
                                } else {
                                    None
                                }
                            } else {
                                Value::from_small_str("")
                            };
                            if let Some(rv) = res_opt {
                                list_buf.clear();
                                if a0.is_heap() { heap.release(a0); }
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = rv;
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Sqrt as u16
                                && ctx != Context::List
                                && list_buf.len() == 1
                                && !has_overloads =>
                        {
                            if let Some(f) = fast_as_f64(list_buf[0]) {
                                list_buf.clear();
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = Value::from_f64(f.sqrt());
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Int as u16
                                && ctx != Context::List
                                && list_buf.len() == 1
                                && !has_overloads =>
                        {
                            if let Some(f) = fast_as_f64(list_buf[0]) {
                                let t = f.trunc();
                                if t.is_finite() && t >= INT48_MIN as f64 && t <= INT48_MAX as f64 {
                                    list_buf.clear();
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(t as i64);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Push as u16
                                && ctx != Context::List
                                && list_buf.len() >= 2
                                && !has_tied_containers
                                && !has_overloads =>
                        {
                            if let Some(aid) = list_buf[0].as_ref_target(heap).or_else(|| list_buf[0].as_heap()) {
                                if (isa_array_mask & (1u64 << (aid.0 & 63))) == 0
                                    && matches!(heap.get(aid), Some(HeapObj::Array(_)))
                                {
                                    let a0 = list_buf[0];
                                    // Items in list_buf[1..] are ALREADY retained by PushList; move ownership directly!
                                    let new_len = if let Some(HeapObj::Array(arr)) = heap.get_mut(aid) {
                                        arr.extend_from_slice(&list_buf[1..]);
                                        arr.len()
                                    } else {
                                        0
                                    };
                                    list_buf.clear();
                                    if a0.is_heap() {
                                        heap.release(a0);
                                    }
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(new_len as i64);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Pop as u16
                                && ctx != Context::List
                                && list_buf.len() == 1
                                && !has_tied_containers
                                && !has_overloads =>
                        {
                            if let Some(aid) = list_buf[0].as_ref_target(heap).or_else(|| list_buf[0].as_heap()) {
                                if (isa_array_mask & (1u64 << (aid.0 & 63))) == 0
                                    && matches!(heap.get(aid), Some(HeapObj::Array(_)))
                                {
                                    let a0 = list_buf[0];
                                    let popped = if let Some(HeapObj::Array(arr)) = heap.get_mut(aid) {
                                        arr.pop().unwrap_or(Value::UNDEF)
                                    } else {
                                        Value::UNDEF
                                    };
                                    list_buf.clear();
                                    if a0.is_heap() {
                                        heap.release(a0);
                                    }
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = popped;
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Ord as u16
                                && ctx != Context::List
                                && list_buf.len() == 1
                                && !has_overloads
                                && !has_tied_scalars =>
                        {
                            let a0 = list_buf[0];
                            let ord_opt: Option<i64> = if let Some((b, l)) = a0.as_small_str() {
                                if l == 0 {
                                    Some(0)
                                } else if b[0] < 0x80 {
                                    Some(b[0] as i64)
                                } else {
                                    None
                                }
                            } else if let Some(id) = a0.as_heap() {
                                match heap.get(id) {
                                    Some(HeapObj::Str(s)) => {
                                        if s.is_empty() {
                                            Some(0)
                                        } else {
                                            let b0 = s.as_bytes()[0];
                                            if b0 < 0x80 { Some(b0 as i64) } else { None }
                                        }
                                    }
                                    _ => None,
                                }
                            } else {
                                None
                            };
                            if let Some(ov) = ord_opt {
                                for av in list_buf.drain(..) {
                                    if av.is_heap() { heap.release(av); }
                                }
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = Value::from_i48_unchecked(ov);
                                if old.is_heap() {
                                    heap.release(old);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Ref as u16 && ctx != Context::List && list_buf.len() == 1 =>
                        {
                            let av = list_buf[0];
                            let out_opt = if let Some(target) = av.as_blessable_or_target(heap) {
                                if heap.blessed(target).is_some() {
                                    None
                                } else {
                                    Some(heap.alloc_str_val(heap.reftype_str(target)))
                                }
                            } else {
                                Some(Value::from_small_str("").unwrap())
                            };
                            if let Some(out) = out_opt {
                                list_buf.clear();
                                if av.is_heap() {
                                    heap.release(av);
                                }
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = out;
                                if old.is_heap() {
                                    heap.release(old);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::SaveLocalGlobal { sigil: GlobalSigil::Scalar, pkg, name }
                            if pkg == SymId::MAIN && name == SymId::UNDERSCORE && !has_tied_scalars =>
                        {
                            let old = heap.cell_get(underscore_cell);
                            if old.is_heap() {
                                heap.retain(old);
                            }
                            local_undo.push(LocalUndo::GlobalScalar { pkg, name, old });
                            continue;
                        }
                        Op::LoadArgsArray { dst } => {
                            let aid = if let Some(id) = frames[fidx].args_id {
                                id
                            } else {
                                let ab = *arg_base;
                                let al = *arg_len;
                                let mut items = heap.take_scratch_vec();
                                items.extend_from_slice(&arg_stack[ab..ab + al]);
                                for &v in &items {
                                    if v.is_heap() {
                                        heap.retain(v);
                                    }
                                }
                                let id = heap.alloc(HeapObj::Array(items));
                                frames[fidx].args_id = Some(id);
                                id
                            };
                            heap.retain_id(aid);
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = Value::from_heap(aid);
                            if old.is_heap() {
                                heap.release(old);
                            }
                            continue;
                        }
                        Op::ArrayLastIdx { dst, arr }
                            if !has_overloads && !has_tied_containers =>
                        {
                            let v = regs[arr as usize];
                            let last = v
                                .as_ref_target(heap)
                                .or_else(|| v.as_heap())
                                .and_then(|id| match heap.get(id) {
                                    Some(HeapObj::Array(a)) => Some(a.len() as i64 - 1),
                                    _ => None,
                                })
                                .unwrap_or(-1);
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = Value::from_i48_unchecked(last);
                            if old.is_heap() {
                                heap.release(old);
                            }
                            continue;
                        }
                        Op::BuildRangeList { lhs, rhs } => {
                            let a = regs[lhs as usize];
                            let b = regs[rhs as usize];
                            if let (Some(ia), Some(ib)) = (a.as_inline_int(), b.as_inline_int()) {
                                if ia > ib {
                                    continue;
                                }
                                let cnt = ib - ia + 1;
                                if cnt <= 4096 {
                                    list_buf.reserve(cnt as usize);
                                    for n in ia..=ib {
                                        list_buf.push(Value::from_i48_unchecked(n));
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::SliceToList { target, is_hash: false }
                            if !has_overloads && !has_tied_containers =>
                        {
                            let tv = regs[target as usize];
                            let tid = tv.as_ref_target(heap).or_else(|| tv.as_heap());
                            let all_int = list_buf.iter().all(|v| v.as_inline_int().is_some());
                            if all_int {
                                if let Some(id) = tid {
                                    if let Some(HeapObj::Array(arr)) = heap.get(id) {
                                        let alen = arr.len() as i64;
                                        let aptr = arr.as_ptr();
                                        let n = list_buf.len();
                                        for idx_slot in list_buf.iter_mut().take(n) {
                                            let mut idx = idx_slot.as_inline_int().unwrap();
                                            if idx < 0 {
                                                idx += alen;
                                            }
                                            let item = if idx >= 0 && idx < alen {
                                                unsafe { *aptr.add(idx as usize) }
                                            } else {
                                                Value::UNDEF
                                            };
                                            *idx_slot = item;
                                        }
                                        for &item in list_buf.iter() {
                                            if item.is_heap() {
                                                heap.retain(item);
                                            }
                                        }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Chomp as u16 && ctx != Context::List && list_buf.len() <= 1 && pos_map.is_empty() =>
                        {
                            if heap.cell_get(irs_cell) == nl_val {
                                let target_cell = if list_buf.is_empty() {
                                    Some(underscore_cell)
                                } else if let Some(cid) = list_buf[0].as_heap() {
                                    if matches!(heap.get(cid), Some(HeapObj::ScalarCell(_))) {
                                        Some(cid)
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };
                                if let Some(cid) = target_cell {
                                    if !list_buf.is_empty() {
                                        for av in list_buf.drain(..) {
                                            if av.is_heap() { heap.release(av); }
                                        }
                                    }
                                    let v = heap.cell_get(cid);
                                    let mut chomped = false;
                                    if let Some((b, l)) = v.as_small_str() {
                                        if l > 0 && b[l - 1] == b'\n' {
                                            let nv = unsafe { Value::from_small_bytes_unchecked(&b[..l - 1]) };
                                            heap.cell_set(cid, nv);
                                            chomped = true;
                                        }
                                    } else if let Some(sid) = v.as_heap() {
                                        if heap.rc_of(sid) == 1 {
                                            if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(sid) {
                                                *ascii_str_cache = None;
                                                if s.ends_with('\n') {
                                                    s.pop();
                                                    chomped = true;
                                                }
                                            }
                                        } else if let Some(HeapObj::Str(s)) = heap.get(sid) {
                                            if s.ends_with('\n') {
                                                let trimmed = s[..s.len() - 1].to_owned();
                                                let nv = heap.alloc_str(trimmed);
                                                heap.cell_set(cid, nv);
                                                if nv.is_heap() { heap.release(nv); }
                                                chomped = true;
                                            }
                                        }
                                    }
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = if chomped { Value::ONE } else { Value::ZERO };
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Deref { dst, src, sigil }
                            if !has_tied_scalars
                                && !has_tied_containers
                                && !has_overloads
                                && !has_stash_hashes
                                && matches!(sigil, GlobalSigil::Array | GlobalSigil::Hash | GlobalSigil::Scalar) =>
                        {
                            let v = regs[src as usize];
                            if let Some(tid) = v.as_ref_target(heap) {
                                let out_opt = match heap.get(tid) {
                                    Some(HeapObj::Array(_)) if sigil == GlobalSigil::Array => Some(Value::from_heap(tid)),
                                    Some(HeapObj::Hash(_)) if sigil == GlobalSigil::Hash => Some(Value::from_heap(tid)),
                                    Some(HeapObj::ScalarCell(inner)) if sigil == GlobalSigil::Scalar => {
                                        let iv = *inner;
                                        if iv.as_heap().is_some_and(|iid| matches!(heap.get(iid), Some(HeapObj::WeakRef(_, _)))) {
                                            None
                                        } else {
                                            Some(iv)
                                        }
                                    }
                                    _ => None,
                                };
                                if let Some(out) = out_opt {
                                    if out.is_heap() {
                                        heap.retain(out);
                                    }
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = out;
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::NewArray { dst } => {
                            let v = heap.take_scratch_vec();
                            let id = heap.alloc(HeapObj::Array(v));
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = Value::from_heap(id);
                            if old.is_heap() { heap.release(old); }
                            continue;
                        }
                        Op::ArrayLen { dst, arr } => {
                            if has_tied_containers || has_overloads || has_stash_hashes {
                                break Some(cur_op);
                            }
                            let v = regs[arr as usize];
                            if let Some(id) = v.as_heap() {
                                let len_opt = match heap.get(id) {
                                    Some(HeapObj::Array(a)) => Some(a.len() as i64),
                                    Some(HeapObj::Hash(h)) => Some(h.len() as i64),
                                    _ => None,
                                };
                                if let Some(len) = len_opt {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(len);
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::ArrayToList { arr } => {
                            if has_tied_containers || has_overloads {
                                break Some(cur_op);
                            }
                            let v = regs[arr as usize];
                            if let Some(id) = v.as_ref_target(heap).or_else(|| v.as_heap()) {
                                if let Some(HeapObj::Array(a)) = heap.get(id) {
                                    let start = list_buf.len();
                                    list_buf.extend_from_slice(a);
                                    for &x in &list_buf[start..] {
                                        if x.is_heap() {
                                            heap.retain(x);
                                        }
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::ListBufTailToArray { dst, from } => {
                            if has_tied_containers || has_overloads {
                                break Some(cur_op);
                            }
                            let f = from as usize;
                            let tv = regs[dst as usize];
                            if let Some(id) = tv.as_heap() {
                                if (isa_array_mask & (1u64 << (id.0 & 63))) != 0 {
                                    break Some(cur_op);
                                }
                                if matches!(heap.get(id), Some(HeapObj::Array(_))) {
                                    let mut vec = if let Some(HeapObj::Array(a)) = heap.get_mut(id) {
                                        std::mem::take(a)
                                    } else {
                                        Vec::new()
                                    };
                                    if f < list_buf.len() {
                                        for &t in &list_buf[f..] {
                                            if t.is_heap() {
                                                heap.retain(t);
                                            }
                                        }
                                    }
                                    for ov in vec.drain(..) {
                                        if ov.is_heap() {
                                            heap.release(ov);
                                        }
                                    }
                                    if f < list_buf.len() {
                                        vec.extend_from_slice(&list_buf[f..]);
                                    }
                                    if let Some(HeapObj::Array(a)) = heap.get_mut(id) {
                                        *a = vec;
                                    } else {
                                        for t in vec {
                                            if t.is_heap() {
                                                heap.release(t);
                                            }
                                        }
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::AssignListToArray { dst } => {
                            if has_tied_containers || has_overloads {
                                break Some(cur_op);
                            }
                            list_written_out = false;
                            let tv = regs[dst as usize];
                            if let Some(id) = tv.as_heap() {
                                if (isa_array_mask & (1u64 << (id.0 & 63))) != 0 {
                                    break Some(cur_op);
                                }
                                if matches!(heap.get(id), Some(HeapObj::Array(_))) {
                                    let mut vec = if let Some(HeapObj::Array(a)) = heap.get_mut(id) {
                                        std::mem::take(a)
                                    } else {
                                        Vec::new()
                                    };
                                    for ov in vec.drain(..) {
                                        if ov.is_heap() {
                                            heap.release(ov);
                                        }
                                    }
                                    vec.extend(list_buf.drain(..));
                                    if let Some(HeapObj::Array(a)) = heap.get_mut(id) {
                                        *a = vec;
                                    } else {
                                        for t in vec {
                                            if t.is_heap() {
                                                heap.release(t);
                                            }
                                        }
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::PushLvalueElem { target, key, is_hash } => {
                            if fast_push_lvalue_elem(regs, target, key, is_hash, list_buf, heap) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::ArrayExtendList { arr } => {
                            if !has_tied_containers
                                && !has_overloads
                                && fast_array_extend_list(regs, arr, list_buf, heap, isa_array_mask)
                            {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::ArrayPush { arr, val } => {
                            if has_tied_containers || has_overloads {
                                break Some(cur_op);
                            }
                            let av = regs[arr as usize];
                            let vv = regs[val as usize];
                            if let Some(tid) = av.as_ref_target(heap).or_else(|| av.as_heap()) {
                                if (isa_array_mask & (1u64 << (tid.0 & 63))) != 0 {
                                    break Some(cur_op);
                                }
                                if let Some(HeapObj::Array(a)) = heap.get_mut(tid) {
                                    a.push(vv);
                                    if vv.is_heap() {
                                        if val != arr {
                                            regs[val as usize] = Value::UNDEF;
                                        } else {
                                            heap.retain(vv);
                                        }
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::ForeachIter { idx_reg, list_arr, item_dst, end_target } => {
                            if has_tied_containers || has_overloads {
                                break Some(cur_op);
                            }
                            if let Some(idx) = regs[idx_reg as usize].as_inline_int() {
                                if idx >= 0 {
                                    let av = regs[list_arr as usize];
                                    let item = if let Some(id) = av.as_ref_target(heap).or_else(|| av.as_heap()) {
                                        match heap.get(id) {
                                            Some(HeapObj::Array(a)) => a.get(idx as usize).copied(),
                                            _ => None,
                                        }
                                    } else {
                                        None
                                    };
                                    if let Some(it) = item {
                                        regs[idx_reg as usize] = Value::from_i48_unchecked(idx + 1);
                                        if it.is_heap() {
                                            heap.retain(it);
                                        }
                                        let slot = &mut regs[item_dst as usize];
                                        let old = *slot;
                                        *slot = it;
                                        if old.is_heap() {
                                            heap.release(old);
                                        }
                                    } else {
                                        ip = end_target as usize;
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::NumEq { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if has_overloads && (va.as_heap().is_some() || vb.as_heap().is_some()) {
                                break Some(cur_op);
                            }
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia == ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let (Some(fa), Some(fb)) = (fast_as_f64(va), fast_as_f64(vb)) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if fa == fb { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let Some((ia, ib)) = fast_val_as_i48(va, heap).zip(fast_val_as_i48(vb, heap)) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia == ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::NumNe { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if has_overloads && (va.as_heap().is_some() || vb.as_heap().is_some()) {
                                break Some(cur_op);
                            }
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia != ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let (Some(fa), Some(fb)) = (fast_as_f64(va), fast_as_f64(vb)) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if fa != fb { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let Some((ia, ib)) = fast_val_as_i48(va, heap).zip(fast_val_as_i48(vb, heap)) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia != ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::NumLt { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if has_overloads && (va.as_heap().is_some() || vb.as_heap().is_some()) {
                                break Some(cur_op);
                            }
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia < ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let (Some(fa), Some(fb)) = (fast_as_f64(va), fast_as_f64(vb)) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if fa < fb { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let Some((ia, ib)) = fast_val_as_i48(va, heap).zip(fast_val_as_i48(vb, heap)) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia < ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::NumLe { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if has_overloads && (va.as_heap().is_some() || vb.as_heap().is_some()) {
                                break Some(cur_op);
                            }
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia <= ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let (Some(fa), Some(fb)) = (fast_as_f64(va), fast_as_f64(vb)) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if fa <= fb { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let Some((ia, ib)) = fast_val_as_i48(va, heap).zip(fast_val_as_i48(vb, heap)) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia <= ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::NumGt { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if has_overloads && (va.as_heap().is_some() || vb.as_heap().is_some()) {
                                break Some(cur_op);
                            }
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia > ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let (Some(fa), Some(fb)) = (fast_as_f64(va), fast_as_f64(vb)) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if fa > fb { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let Some((ia, ib)) = fast_val_as_i48(va, heap).zip(fast_val_as_i48(vb, heap)) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia > ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::NumGe { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if has_overloads && (va.as_heap().is_some() || vb.as_heap().is_some()) {
                                break Some(cur_op);
                            }
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia >= ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let (Some(fa), Some(fb)) = (fast_as_f64(va), fast_as_f64(vb)) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if fa >= fb { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            } else if let Some((ia, ib)) = fast_val_as_i48(va, heap).zip(fast_val_as_i48(vb, heap)) {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia >= ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::BlessConst { dst, obj, pkg } => {
                            let ov = regs[obj as usize];
                            if let Some(tid) = ov.as_blessable_or_target(heap) {
                                heap.set_blessed(tid, Some(pkg));
                                heap.retain(ov);
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = ov;
                                if old.is_heap() {
                                    heap.release(old);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::SubstRegex { dst, target_out, target, rx_idx, repl_reg, negated, non_destructive }
                            if !vm_uses_match_vars && pos_map.is_empty() && !has_overloads =>
                        {
                            if let Some(Some(rx)) = sub.regexes.get(rx_idx as usize) {
                                if fast_subst_regex_op(
                                    rx,
                                    regs,
                                    heap,
                                    last_captures,
                                    dst,
                                    target_out,
                                    target,
                                    repl_reg,
                                    negated,
                                    non_destructive,
                                ) {
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::NewCell { dst, init } => {
                            let iv = regs[init as usize];
                            let cid = heap.alloc_cell(iv);
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = Value::from_heap(cid);
                            if old.is_heap() {
                                heap.release(old);
                            }
                            continue;
                        }
                        Op::StoreCell { cell, src } => {
                            if has_tied_scalars || !pos_map.is_empty() {
                                break Some(cur_op);
                            }
                            if let Some(cid) = regs[cell as usize].as_heap() {
                                let sv = regs[src as usize];
                                heap.cell_set(cid, sv);
                                if !heap.pending_destroys.is_empty() {
                                    break Some(Op::DrainDestroys);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::LoadUpval { dst, idx } => {
                            if has_tied_scalars {
                                break Some(cur_op);
                            }
                            let val = if let Some(&uid) = frames[fidx].upvalues.get(idx as usize) {
                                if matches!(heap.get(uid), Some(HeapObj::ScalarCell(_))) {
                                    let v = heap.cell_get(uid);
                                    if v.is_heap() {
                                        heap.retain(v);
                                    }
                                    v
                                } else {
                                    heap.retain_id(uid);
                                    Value::from_heap(uid)
                                }
                            } else {
                                Value::UNDEF
                            };
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = val;
                            if old.is_heap() {
                                heap.release(old);
                            }
                            continue;
                        }
                        Op::StoreUpval { idx, src } => {
                            if has_tied_scalars || !pos_map.is_empty() {
                                break Some(cur_op);
                            }
                            if let Some(&uid) = frames[fidx].upvalues.get(idx as usize) {
                                let sv = regs[src as usize];
                                heap.cell_set(uid, sv);
                                if !heap.pending_destroys.is_empty() {
                                    break Some(Op::DrainDestroys);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::CallValue { dst, callee, ctx }
                            if !has_sig_handlers
                                && !has_overloads
                                && frames.len() < MAX_CALL_DEPTH =>
                        {
                            let call_ctx = resolve_effective_call_ctx(ops, ip, dst, ctx, frames[fidx].call_ctx);
                            if true {
                                if let Some(cid) = regs[callee as usize].as_heap() {
                                    if let Some(HeapObj::Closure { func_id: fid_c, upvalues, .. }) = heap.get(cid) {
                                        let fid_c = *fid_c;
                                        if (fid_c & 0x8000_0000) == 0 {
                                            let uptr = upvalues.as_ptr();
                                            let ulen = upvalues.len();
                                            let upvals = if ulen == 0 {
                                                Vec::new()
                                            } else {
                                                let slice = unsafe { std::slice::from_raw_parts(uptr, ulen) };
                                                for &u in slice {
                                                    heap.retain_id(u);
                                                }
                                                if let Some(mut v) = upval_vec_pool.pop() {
                                                    v.clear();
                                                    v.extend_from_slice(slice);
                                                    v
                                                } else {
                                                    slice.to_vec()
                                                }
                                            };
                                            let caller = &mut frames[fidx];
                                            caller.ip = ip;
                                            caller.arg_base = *arg_base;
                                            caller.arg_len = *arg_len;
                                            let new_arg_base = arg_stack.len();
                                            let new_arg_len = list_buf.len();
                                            if new_arg_len > 0 {
                                                arg_stack.extend(list_buf.drain(..));
                                            }
                                            let new_base = regs_all.len();
                                            let new_sub = &subs[fid_c as usize];
                                            let new_nregs = (new_sub.num_regs as usize).max(1);
                                            regs_all.resize(new_base + new_nregs, Value::UNDEF);
                                            let new_warn = if new_sub.uses_warnings {
                                                new_sub.warnings_mask
                                            } else {
                                                warn_flags::NONE
                                            };
                                            let prev_lw = list_written_out;
                                            list_written_out = false;
                                            frames.push(CallFrame {
                                                func_id: fid_c,
                                                ip: 0,
                                                base_reg: new_base,
                                                dst_reg: Some(dst),
                                                call_ctx,
                                                arg_base: new_arg_base,
                                                arg_orig_base: new_arg_base,
                                                arg_len: new_arg_len,
                                                args_id: None,
                                                upvalues: upvals,
                                                local_undo_mark: local_undo.len(),
                                                local_marks_len: local_marks.len(),
                                                package: new_sub.package,
                                                warnings_mask: new_warn,
                                                return_to_host: false,
                                                eval_text: None,
                                                method_ctx: None,
                                                prev_list_written: prev_lw,
                                            });
                                            *arg_base = new_arg_base;
                                            *arg_len = new_arg_len;
                                            fidx = frames.len() - 1;
                                            sub = new_sub;
                                            ops = &sub.ops;
                                            ops_len = ops.len();
                                            ip = 0;
                                            regs = &mut regs_all[new_base..];
                                            continue;
                                        }
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::CallNamed { dst, name, pkg, ctx }
                            if !has_sig_handlers
                                && sub_ic16_epoch == isa_epoch
                                && frames.len() < MAX_CALL_DEPTH =>
                        {
                            let call_ctx = resolve_effective_call_ctx(ops, ip, dst, ctx, frames[fidx].call_ctx);
                            if true {
                                let slot_idx = ((pkg.0.wrapping_mul(31) ^ name.0) & 15) as usize;
                                let (cp, cm, hit_cid) = sub_ic16[slot_idx];
                                if cp == pkg && cm == name && hit_cid != GcId(0) {
                                    if let Some(HeapObj::Closure { func_id: fid_c, upvalues, .. }) = heap.get(hit_cid) {
                                        let fid_c = *fid_c;
                                        if (fid_c & 0x8000_0000) == 0 {
                                            let uptr = upvalues.as_ptr();
                                            let ulen = upvalues.len();
                                            let upvals = if ulen == 0 {
                                                Vec::new()
                                            } else {
                                                let slice = unsafe { std::slice::from_raw_parts(uptr, ulen) };
                                                for &u in slice {
                                                    heap.retain_id(u);
                                                }
                                                if let Some(mut v) = upval_vec_pool.pop() {
                                                    v.clear();
                                                    v.extend_from_slice(slice);
                                                    v
                                                } else {
                                                    slice.to_vec()
                                                }
                                            };
                                            let caller = &mut frames[fidx];
                                            caller.ip = ip;
                                            caller.arg_base = *arg_base;
                                            caller.arg_len = *arg_len;
                                            let new_arg_base = arg_stack.len();
                                            let new_arg_len = list_buf.len();
                                            if new_arg_len > 0 {
                                                arg_stack.extend(list_buf.drain(..));
                                            }
                                            let new_base = regs_all.len();
                                            let new_sub = &subs[fid_c as usize];
                                            let new_nregs = (new_sub.num_regs as usize).max(1);
                                            regs_all.resize(new_base + new_nregs, Value::UNDEF);
                                            let new_warn = if new_sub.uses_warnings {
                                                new_sub.warnings_mask
                                            } else {
                                                warn_flags::NONE
                                            };
                                            let prev_lw = list_written_out;
                                            list_written_out = false;
                                            frames.push(CallFrame {
                                                func_id: fid_c,
                                                ip: 0,
                                                base_reg: new_base,
                                                dst_reg: Some(dst),
                                                call_ctx,
                                                arg_base: new_arg_base,
                                                arg_orig_base: new_arg_base,
                                                arg_len: new_arg_len,
                                                args_id: None,
                                                upvalues: upvals,
                                                local_undo_mark: local_undo.len(),
                                                local_marks_len: local_marks.len(),
                                                package: new_sub.package,
                                                warnings_mask: new_warn,
                                                return_to_host: false,
                                                eval_text: None,
                                                method_ctx: None,
                                                prev_list_written: prev_lw,
                                            });
                                            *arg_base = new_arg_base;
                                            *arg_len = new_arg_len;
                                            fidx = frames.len() - 1;
                                            sub = new_sub;
                                            ops = &sub.ops;
                                            ops_len = ops.len();
                                            ip = 0;
                                            regs = &mut regs_all[new_base..];
                                            continue;
                                        }
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Return { src, has_val, from_list: false } if !has_sig_handlers => {
                            let f = &frames[fidx];
                            let undo_ok = local_undo.len() == f.local_undo_mark
                                || (!has_tied_scalars
                                    && local_undo[f.local_undo_mark..].iter().all(|u| {
                                        matches!(
                                            u,
                                            LocalUndo::GlobalScalar {
                                                pkg: SymId::MAIN,
                                                name: SymId::UNDERSCORE,
                                                ..
                                            }
                                        )
                                    }));
                            if !f.return_to_host
                                && undo_ok
                                && local_marks.len() == f.local_marks_len
                                && heap.pending_destroys.is_empty()
                                && try_stack.last().map(|t| t.frame_depth <= fidx).unwrap_or(true)
                            {
                                let call_ctx = f.call_ctx;
                                let val = if has_val {
                                    let v = regs[src as usize];
                                    if v.is_heap() {
                                        heap.retain(v);
                                    }
                                    if call_ctx == Context::List && !list_written_out {
                                        for old in list_buf.drain(..) {
                                            if old.is_heap() {
                                                heap.release(old);
                                            }
                                        }
                                        if v.is_heap() {
                                            heap.retain(v);
                                        }
                                        list_buf.push(v);
                                    }
                                    v
                                } else {
                                    if call_ctx == Context::List {
                                        for old in list_buf.drain(..) {
                                            if old.is_heap() {
                                                heap.release(old);
                                            }
                                        }
                                    }
                                    Value::UNDEF
                                };
                                let mut popped = frames.pop().unwrap();
                                while local_undo.len() > popped.local_undo_mark {
                                    if let Some(LocalUndo::GlobalScalar { old, .. }) = local_undo.pop() {
                                        heap.cell_set(underscore_cell, old);
                                        if old.is_heap() {
                                            heap.release(old);
                                        }
                                    }
                                }
                                list_written_out = if call_ctx == Context::List {
                                    true
                                } else {
                                    popped.prev_list_written
                                };
                                for i in popped.base_reg..regs_all.len() {
                                    let v = regs_all[i];
                                    if v.is_heap() {
                                        regs_all[i] = Value::UNDEF;
                                        heap.release(v);
                                    }
                                }
                                regs_all.truncate(popped.base_reg);
                                for i in popped.arg_orig_base..arg_stack.len() {
                                    let v = arg_stack[i];
                                    if v.is_heap() {
                                        heap.release(v);
                                    }
                                }
                                arg_stack.truncate(popped.arg_orig_base);
                                if let Some(aid) = popped.args_id {
                                    heap.release_id(aid);
                                }
                                if !popped.upvalues.is_empty() {
                                    for &u in &popped.upvalues {
                                        heap.release_id(u);
                                    }
                                    let uv = std::mem::take(&mut popped.upvalues);
                                    if uv.capacity() <= 8 && upval_vec_pool.len() < 64 {
                                        upval_vec_pool.push(uv);
                                    }
                                }
                                if !pos_map.is_empty() {
                                    pos_map.retain_alive(popped.base_reg, heap);
                                }
                                fidx = frames.len() - 1;
                                let caller = &frames[fidx];
                                ip = caller.ip;
                                let cbase = caller.base_reg;
                                *arg_base = caller.arg_base;
                                *arg_len = caller.arg_len;
                                if let Some(dr) = popped.dst_reg {
                                    let slot = &mut regs_all[cbase + dr as usize];
                                    let old = *slot;
                                    *slot = val;
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                } else if val.is_heap() {
                                    heap.release(val);
                                }
                                last_ret = val;
                                sub = &subs[caller.func_id as usize];
                                ops = &sub.ops;
                                ops_len = ops.len();
                                regs = &mut regs_all[cbase..];
                                if !heap.pending_destroys.is_empty() {
                                    break Some(Op::DrainDestroys);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::MakeClosure { dst, proto_idx } => {
                            let proto_fid = sub.sub_protos[proto_idx as usize];
                            let descs = &subs[proto_fid as usize].upvalues;
                            let mut all_local_cell = true;
                            for d in descs {
                                if !d.is_local || !d.is_cell {
                                    all_local_cell = false;
                                    break;
                                }
                            }
                            if all_local_cell {
                                let mut upvals = heap.take_gcid_vec(descs.len());
                                let mut ok = true;
                                for d in descs {
                                    if let Some(uid) = regs[d.index as usize].as_heap() {
                                        heap.retain_id(uid);
                                        upvals.push(uid);
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                }
                                if ok {
                                    let cid = heap.alloc(HeapObj::Closure {
                                        func_id: proto_fid,
                                        upvalues: upvals,
                                        package: frames[fidx].package,
                                    });
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_heap(cid);
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                } else {
                                    for uid in upvals {
                                        heap.release_id(uid);
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        other => break Some(other),
                    }
                }
            };
            let fid = self.frames[fidx].func_id as usize;
            let base = self.frames[fidx].base_reg;
            self.frames[fidx].arg_base = arg_base_out;
            self.frames[fidx].arg_len = arg_len_out;
            self.list_written = list_written_out;
            let op = match op {
                None => {
                    self.frames[fidx].ip = ip;
                    let popped = self.pop_frame();
                    if popped.return_to_host {
                        return Ok(last_ret);
                    }
                    continue;
                }
                Some(o) => o,
            };
            self.frames[fidx].ip = ip;

            // Ultra-fast bypass for monomorphic OO method calls & leaf returns (skips Result closure).
            match op {
                Op::LoopCtlNonLocal { kind, label } => {
                    match self.exec_loop_ctl_non_local_op(fidx, fid, ip, stop_depth, kind, label) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => return Err(e),
                    }
                }
                Op::CallNamed { dst, name, pkg, ctx } => {
                    if self.sub_ic16_epoch != self.isa_epoch {
                        self.sub_ic16 = [(SymId::EMPTY, SymId::EMPTY, GcId(0)); 16];
                        self.sub_ic16_epoch = self.isa_epoch;
                    }
                    let slot_idx = ((pkg.0.wrapping_mul(31) ^ name.0) & 15) as usize;
                    let (cp, cm, hit_cid) = self.sub_ic16[slot_idx];
                    let cid_opt = if cp == pkg && cm == name && hit_cid != GcId(0) {
                        Some(hit_cid)
                    } else {
                        self.ensure_builtin_pkg_loaded(pkg);
                        let found = self
                            .find_sub_in_pkg(pkg, name)
                            .or_else(|| self.find_sub_in_pkg(SymId::MAIN, name))
                            .and_then(|cv| cv.as_heap());
                        if let Some(cid) = found {
                            self.sub_ic16[slot_idx] = (pkg, name, cid);
                        }
                        found
                    };
                    if let Some(cid) = cid_opt {
                        let closure_info = match self.heap.get(cid) {
                            Some(HeapObj::Closure { func_id, upvalues, .. }) if (*func_id & 0x8000_0000) == 0 => {
                                Some((*func_id, upvalues.as_ptr(), upvalues.len()))
                            }
                            _ => None,
                        };
                        if let Some((fid_c, uptr, ulen)) = closure_info {
                            let eff_ctx = self.effective_call_ctx(fidx, ip, dst, ctx);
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
                            continue;
                        }
                    }
                }
                Op::Return { src, has_val, from_list } => {
                    let f = &self.frames[fidx];
                    if !f.return_to_host
                        && f.args_id.is_none()
                        && self.local_undo.len() == f.local_undo_mark
                        && self.local_marks.len() == f.local_marks_len
                        && self.heap.pending_destroys.is_empty()
                    {
                        let call_ctx = f.call_ctx;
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
                            let v = self.regs[base + src as usize];
                            if v.is_heap() { self.heap.retain(v); }
                            if call_ctx == Context::List && !self.list_written {
                                for old in self.list_buf.drain(..) { self.heap.release(old); }
                                if v.is_heap() { self.heap.retain(v); }
                                self.list_buf.push(v);
                                self.list_written = true;
                            }
                            v
                        };
                        let mut popped = self.frames.pop().unwrap();
                        if call_ctx != Context::List {
                            self.list_written = popped.prev_list_written;
                        } else {
                            self.list_written = true;
                        }
                        for i in popped.base_reg..self.regs.len() {
                            let v = self.regs[i];
                            if v.is_heap() {
                                self.regs[i] = Value::UNDEF;
                                self.heap.release(v);
                            }
                        }
                        self.regs.truncate(popped.base_reg);
                        for i in popped.arg_orig_base..self.arg_stack.len() {
                            let v = self.arg_stack[i];
                            if v.is_heap() {
                                self.heap.release(v);
                            }
                        }
                        self.arg_stack.truncate(popped.arg_orig_base);
                        if !popped.upvalues.is_empty() {
                            for &u in &popped.upvalues {
                                self.heap.release_id(u);
                            }
                            let uv = std::mem::take(&mut popped.upvalues);
                            self.recycle_upval_vec(uv);
                        }
                        last_ret = val;
                        if let Some(dr) = popped.dst_reg {
                            let caller_base = self.frames.last().unwrap().base_reg;
                            self.set_reg_owned(caller_base, dr, val);
                        } else if val.is_heap() {
                            self.heap.release(val);
                        }
                        continue;
                    }
                }
                _ => {}
            }

            let mut host_return = false;
            let step_res: VmResult<()> = (|| {
                match op {
                    Op::Nop => {}
                    Op::LoadConst { dst, idx } => {
                        let v = self.subs[fid].const_vals[idx as usize];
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
                        let v = self.regs[base + src as usize];
                        self.set_reg(base, dst, v);
                    }
                    Op::ShiftArg { dst } => {
                        let aid_opt = self.frames[fidx].args_id;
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
                                self.arg_stack[f.arg_base] = Value::UNDEF;
                                f.arg_base += 1;
                                f.arg_len -= 1;
                                val
                            } else {
                                Value::UNDEF
                            }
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
                            self.heap.release(old);
                        }
                    }
                    Op::ClearRegs { start, count } | Op::ClearRegsKeepStr { start, count } => {
                        let s = base + start as usize;
                        let e = s + count as usize;
                        for idx in (s..e).rev() {
                            if !self.pos_map.is_empty() {
                                self.pos_map.remove(&PosKey::Local(idx));
                            }
                            let old = self.regs[idx];
                            self.regs[idx] = Value::UNDEF;
                            if old.is_heap() {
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
                        let iv = self.regs[base + init as usize];
                        let cid = self.heap.alloc_cell(iv);
                        self.set_reg_owned(base, dst, Value::from_heap(cid));
                    }
                    Op::LoadCell { dst, cell } => {
                        let cv = self.regs[base + cell as usize];
                        let val = if let Some(cid) = cv.as_heap() {
                            if !self.tied_scalars.is_empty() {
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
                        let cv = self.regs[base + cell as usize];
                        let sv = self.regs[base + src as usize];
                        if let Some(cid) = cv.as_heap() {
                            self.invalidate_pos_cell(cid);
                            if !self.tied_scalars.is_empty() {
                                self.write_cell_maybe_tied(cid, sv)?;
                            } else {
                                self.heap.cell_set(cid, sv);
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
                            let sv = self.regs[base + src as usize];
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
                        if sigil == GlobalSigil::Scalar {
                            let cid = self.ensure_global_scalar_cell(pkg, name);
                            if !self.tied_scalars.is_empty() {
                                let v = self.read_cell_maybe_tied(cid)?;
                                self.set_reg_owned(base, dst, v);
                            } else {
                                if !(pkg == SymId::MAIN && name == SymId::UNDERSCORE) {
                                    self.record_scalar_ic4(pkg, name, cid);
                                }
                                let v = self.heap.cell_get(cid);
                                self.set_reg(base, dst, v);
                            }
                        } else {
                            let v = match sigil {
                                GlobalSigil::Array => Value::from_heap(self.get_global_array(pkg, name)),
                                GlobalSigil::Hash => Value::from_heap(self.get_global_hash(pkg, name)),
                                GlobalSigil::Code => self.find_sub_in_pkg(pkg, name).unwrap_or(Value::UNDEF),
                                GlobalSigil::Glob => Value::from_heap(self.get_or_create_glob(pkg, name)),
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
                                self.record_container_ic4(sigil, pkg, name, aid);
                                aid
                            }
                            GlobalSigil::Hash => {
                                let hid = self.get_global_hash(pkg, name);
                                self.record_container_ic4(sigil, pkg, name, hid);
                                hid
                            }
                            _ => self.get_or_create_glob(pkg, name),
                        };
                        self.set_reg(base, dst, Value::from_heap(id));
                    }
                    Op::SaveLocalGlobal { sigil, pkg, name } => {
                        if sigil == GlobalSigil::Scalar {
                            let old = self.get_global_scalar(pkg, name);
                            self.heap.retain(old);
                            self.local_undo.push(LocalUndo::GlobalScalar { pkg, name, old });
                        }
                    }
                    Op::SaveLocalElem { target, key, is_hash } => {
                        self.exec_save_local_elem_op(base, target, key, is_hash);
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
                        let v = self.deref_lvalue_elem(raw_v);
                        self.set_reg(base, dst, v);
                    }
                    Op::LoadPackage { dst } => {
                        let p = self.interner.resolve(self.frames[fidx].package).to_owned();
                        let v = self.heap.alloc_str(p);
                        self.set_reg_owned(base, dst, v);
                    }
                    Op::LoadCurrentSub { dst } => {
                        let cur_fid = self.frames[fidx].func_id;
                        let sname = self.interner.resolve(self.subs[cur_fid as usize].name);
                        if cur_fid == 0 || sname == "main" {
                            self.set_reg_owned(base, dst, Value::UNDEF);
                        } else {
                            let upvalues = self.frames[fidx].upvalues.clone();
                            for &u in &upvalues {
                                self.heap.retain_id(u);
                            }
                            let pkg = self.frames[fidx].package;
                            let cid = self.heap.alloc(HeapObj::Closure {
                                func_id: cur_fid,
                                upvalues,
                                package: pkg,
                            });
                            self.set_reg_owned(base, dst, Value::from_heap(cid));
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
                        let av = self.regs[base + arr as usize];
                        if let Some(tid) = av.as_ref_target(&self.heap).or_else(|| av.as_heap()) {
                            if let Some(HeapObj::Array(a)) = self.heap.get_mut(tid) {
                                a.extend(self.list_buf.drain(..));
                                if self.isa_array_ids.contains(&tid) {
                                    self.isa_epoch += 1;
                                }
                            } else {
                                for v in self.list_buf.drain(..) {
                                    self.heap.release(v);
                                }
                            }
                        } else {
                            for v in self.list_buf.drain(..) {
                                self.heap.release(v);
                            }
                        }
                    }
                    Op::ArrayPush { arr, val } => {
                        let av = self.regs[base + arr as usize];
                        let vv = self.regs[base + val as usize];
                        if let Some(tid) = av.as_ref_target(&self.heap).or_else(|| av.as_heap()) {
                            if let Some(&tie_obj) = self.tied_arrays.get(&tid) {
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
                                    if self.isa_array_ids.contains(&tid) {
                                        self.isa_epoch += 1;
                                    }
                                    if vv.is_heap() {
                                        if val != arr {
                                            self.regs[base + val as usize] = Value::UNDEF;
                                        } else {
                                            self.heap.retain(vv);
                                        }
                                    }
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
                        let v = self.regs[base + val as usize];
                        if v.is_heap() {
                            self.heap.retain(v);
                        }
                        let rv = self.heap.alloc_array_ref1(v);
                        self.set_reg_owned(base, dst, rv);
                    }
                    Op::NewHashRefFromList { dst } => {
                        let mut map = PerlHash::new();
                        let len = self.list_buf.len();
                        let mut i = 0;
                        while i < len {
                            let kv = self.list_buf[i];
                            let v = if i + 1 < len { self.list_buf[i + 1] } else { Value::UNDEF };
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
                        self.list_buf.clear();
                        let rv = self.heap.alloc_hash_ref(map);
                        self.set_reg_owned(base, dst, rv);
                    }
                    Op::NewHashRef1 { dst, key_idx, val } => {
                        let kv = self.subs[fid].const_str_vals[key_idx as usize];
                        let vv = self.regs[base + val as usize];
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
                        let val1 = self.regs[base + v1 as usize];
                        let val2 = self.regs[base + v2 as usize];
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
                        let va = self.regs[base + src as usize];
                        if let Some(ia) = va.as_inline_int() {
                            self.set_reg_owned(base, dst, Value::from_i48_unchecked(perl_mod_i64(ia, imm as i64)));
                        } else {
                            let r = Value::from_i64(perl_mod_i64(va.to_i64(&self.heap), imm as i64), &mut self.heap);
                            self.set_reg_owned(base, dst, r);
                        }
                    }
                    Op::SplitSpaceToArray { dst_arr, src_str } => {
                        self.exec_split_space_to_array_op(base, dst_arr, src_str);
                    }
                    Op::SplitLitToArray { dst_arr, src_str, sep_idx } => {
                        self.exec_split_lit_to_array_op(fid, base, dst_arr, src_str, sep_idx);
                    }
                    Op::MakeRef { dst, src } => {
                        let v = self.regs[base + src as usize];
                        let tid = if let Some(id) = v.as_heap() {
                            id
                        } else {
                            self.heap.alloc_cell(v)
                        };
                        let rv = self.heap.alloc_ref(tid);
                        if v.as_heap().is_none() {
                            self.heap.release_id(tid);
                        }
                        self.set_reg_owned(base, dst, rv);
                    }
                    Op::MakeScalarRef { dst, src } => {
                        let v = self.regs[base + src as usize];
                        let cid = self.heap.alloc_cell(v);
                        let rv = self.heap.alloc_ref(cid);
                        self.heap.release_id(cid);
                        self.set_reg_owned(base, dst, rv);
                    }
                    Op::Deref { dst, src, sigil } => {
                        self.exec_deref_op(fidx, base, dst, src, sigil)?;
                    }
                    Op::ArrayLen { dst, arr } => {
                        let mut v = self.regs[base + arr as usize];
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
                            if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
                        let v = self.regs[base + arr as usize];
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
                        if let Some(id) = tid {
                            if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
                        let v = self.regs[base + arr as usize];
                        let ov_opt = self.resolve_overload_container(v, false)?;
                        let tgt = ov_opt.unwrap_or(v);
                        if let Some(id) = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap()) {
                            if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
                                let items: Vec<Value> = match self.heap.get(id) {
                                    Some(HeapObj::Array(a)) => a.clone(),
                                    _ => Vec::new(),
                                };
                                for x in items {
                                    self.heap.retain(x);
                                    self.list_buf.push(x);
                                }
                            }
                        }
                        if let Some(ov) = ov_opt {
                            self.heap.release(ov);
                        }
                    }
                    Op::JoinArrayWithListSep { dst, arr } => {
                        let sep = self.get_global_scalar_str(SymId::MAIN, SymId::LIST_SEP);
                        let v = self.regs[base + arr as usize];
                        let ov_opt = self.resolve_overload_container(v, false)?;
                        let tgt = ov_opt.unwrap_or(v);
                        let mut out = String::new();
                        if let Some(id) = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap()) {
                            if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
                                for (idx, item) in a.iter().enumerate() {
                                    if idx > 0 {
                                        out.push_str(&sep);
                                    }
                                    out.push_str(&item.to_perl_string(&self.heap, &self.interner));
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
                        let v = self.regs[base + arr_or_hash as usize];
                        let ov_opt = self.resolve_overload_container(v, true)?;
                        let tgt = ov_opt.unwrap_or(v);
                        if let Some(id) = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap()) {
                            if let Some(&tie_obj) = self.tied_hashes.get(&id) {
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
                                if let Some(&pkg) = self.stash_hashes.get(&id) {
                                    self.sync_stash_hash(pkg, id);
                                }
                                let pairs: Vec<(String, Value)> = match self.heap.get(id) {
                                    Some(HeapObj::Hash(m)) => m.entries_vec(),
                                    _ => Vec::new(),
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
                        self.exec_assign_list_to_hash_op(base, dst)?;
                    }
                    Op::ListBufGet { dst, idx } => {
                        let v = self.list_buf.get(idx as usize).copied().unwrap_or(Value::UNDEF);
                        self.set_reg(base, dst, v);
                    }
                    Op::ListBufTailToArray { dst, from } => {
                        let f = from as usize;
                        let tail: Vec<Value> = if f < self.list_buf.len() {
                            self.list_buf[f..].to_vec()
                        } else {
                            Vec::new()
                        };
                        for &t in &tail {
                            self.heap.retain(t);
                        }
                        if let Some(id) = self.regs[base + dst as usize].as_ref_target(&self.heap).or_else(|| self.regs[base + dst as usize].as_heap()) {
                            if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
                        if let Some(id) = self.regs[base + dst as usize].as_ref_target(&self.heap).or_else(|| self.regs[base + dst as usize].as_heap()) {
                            if let Some(&tie_obj) = self.tied_hashes.get(&id) {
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
                            let mut map = PerlHash::new();
                            let mut i = f;
                            while i < self.list_buf.len() {
                                let v = self.list_buf.get(i + 1).copied().unwrap_or(Value::UNDEF);
                                let old = {
                                    let k = self.list_buf[i].to_perl_string(&self.heap, &self.interner);
                                    if id == self.sig_hash_id {
                                        let ks = k.into_owned();
                                        self.sync_sig_entry(&ks, v);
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
                        let v = self.regs[base + src as usize];
                        self.heap.retain(v);
                        self.list_buf.push(v);
                    }
                    Op::PushListFlatten { src, sigil } => {
                        self.exec_push_list_flatten_op(base, src, sigil)?;
                    }
                    Op::PopListTo { dst } => {
                        let v = self.list_buf.pop().unwrap_or(Value::UNDEF);
                        for rest in self.list_buf.drain(..) {
                            self.heap.release(rest);
                        }
                        self.set_reg_owned(base, dst, v);
                    }
                    Op::ListLen { dst } => {
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(self.list_buf.len() as i64));
                    }
                    Op::BuildRangeList { lhs, rhs } => {
                        self.exec_build_range_list_op(base, lhs, rhs);
                    }
                    Op::ArrayGetImm { dst, target, idx } => {
                        let mut tv = self.regs[base + target as usize];
                        if tv.is_undef() {
                            let v = self.heap.take_scratch_vec();
                            let rv = self.heap.alloc_array_ref(v);
                            self.set_reg_owned(base, target, rv);
                            tv = rv;
                        }
                        let ov_opt = self.resolve_overload_container(tv, false)?;
                        let tgt = ov_opt.unwrap_or(tv);
                        let tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
                        if let Some(id) = tid {
                            if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
                        let out = if let Some(id) = tid {
                            match self.heap.get(id) {
                                Some(HeapObj::Array(arr)) => arr.get(idx as usize).copied().unwrap_or(Value::UNDEF),
                                _ => Value::UNDEF,
                            }
                        } else {
                            Value::UNDEF
                        };
                        self.set_reg(base, dst, out);
                        if let Some(ov) = ov_opt { self.heap.release(ov); }
                    }
                    Op::HashGetConst { dst, target, key_idx } => {
                        self.exec_hash_get_const_op(fid, base, dst, target, key_idx)?;
                    }
                    Op::IndexGet { dst, target, key, is_hash } => {
                        let mut tv = self.regs[base + target as usize];
                        let kv = self.regs[base + key as usize];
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
                        let tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
                        if let Some(id) = tid {
                            if is_hash {
                                if let Some(&tie_obj) = self.tied_hashes.get(&id) {
                                    let out = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[kv], Context::Scalar) {
                                        Some(res) => res?,
                                        None => Value::UNDEF,
                                    };
                                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                                    self.set_reg_owned(base, dst, out);
                                    return Ok(());
                                }
                            } else if let Some(&tie_obj) = self.tied_arrays.get(&id) {
                                if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&id) {
                                    self.isa_epoch += 1;
                                }
                                let mut idx = kv.to_i64(&self.heap);
                                if idx < 0 {
                                    if let Some(res) = self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                                        let rv = res?;
                                        idx += rv.to_i64(&self.heap);
                                        self.heap.release(rv);
                                    }
                                }
                                let out = if idx >= 0 {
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
                                if let Some(&pkg) = self.stash_hashes.get(&id) {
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
                                match self.heap.get(id) {
                                    Some(HeapObj::Array(arr)) => {
                                        if idx < 0 { idx += arr.len() as i64; }
                                        if idx >= 0 {
                                            let raw = arr.get(idx as usize).copied().unwrap_or(Value::UNDEF);
                                            self.deref_lvalue_elem(raw)
                                        } else {
                                            Value::UNDEF
                                        }
                                    }
                                    _ => Value::UNDEF,
                                }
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
                        self.exec_hash_inc_op(base, target, key, delta, dst, is_post, want_val, magic_str);
                    }
                    Op::HashAddVal { target, key, rhs, dst, want_val } => {
                        let mut tv = self.regs[base + target as usize];
                        if tv.is_undef() {
                            let rv = self.heap.alloc_hash_ref(PerlHash::new());
                            self.set_reg_owned(base, target, rv);
                            tv = rv;
                        }
                        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                        let kv = self.regs[base + key as usize];
                        let rv = self.regs[base + rhs as usize];
                        let Some(id) = tid else {
                            if want_val {
                                let nv = self.num_to_value(rv.to_f64(&self.heap));
                                self.set_reg_owned(base, dst, nv);
                            }
                            return Ok(());
                        };
                        let key_s = kv.to_perl_string(&self.heap, &self.interner).into_owned();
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

                    // Fast unboxed 48-bit integer arithmetic with exact i128 (full IV+UV 64-bit) promotion!
                    Op::Add { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        if let (Some(ia), Some(ib)) = (va.as_exact_i128(&self.heap), vb.as_exact_i128(&self.heap)) {
                            if let Some(s) = ia.checked_add(ib) {
                                if s >= i64::MIN as i128 && s <= u64::MAX as i128 {
                                    let r = Value::from_i128(s, &mut self.heap);
                                    self.set_reg_owned(base, dst, r);
                                    return Ok(());
                                }
                            }
                        }
                        let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                        let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                        let r = self.num_to_value(fa + fb);
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::AddImm { dst, src, imm } => {
                        let va = self.regs[base + src as usize];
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
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        if !self.overloads.is_empty() {
                            if let Some(res) = self.call_binop_overload(va, vb, "*") {
                                let rv = res?;
                                self.set_reg_owned(base, dst, rv);
                                return Ok(());
                            }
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
                        let va_v = self.regs[base + a as usize];
                        let vb_v = self.regs[base + b as usize];
                        if !self.overloads.is_empty() {
                            if let Some(res) = self.call_binop_overload(va_v, vb_v, "/") {
                                let rv = res?;
                                self.set_reg_owned(base, dst, rv);
                                return Ok(());
                            }
                        }
                        let va = if !self.overloads.is_empty() && self.is_overloaded(va_v) { self.overload_to_f64(va_v)? } else { va_v.to_f64(&self.heap) };
                        let vb = if !self.overloads.is_empty() && self.is_overloaded(vb_v) { self.overload_to_f64(vb_v)? } else { vb_v.to_f64(&self.heap) };
                        if vb == 0.0 {
                            return Err(format!("Illegal division by zero at {} line {}.\n", self.current_file(), self.current_line()));
                        }
                        let r = self.num_to_value(va / vb);
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::Mod { dst, a, b } => {
                        const I64_BOUND: f64 = 9_223_372_036_854_775_808.0; // 2^63
                        let va_val = self.regs[base + a as usize];
                        let vb_val = self.regs[base + b as usize];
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
                                return Err(format!("Illegal modulus zero at {} line {}.\n", self.current_file(), self.current_line()));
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
                                return Err(format!("Illegal modulus zero at {} line {}.\n", self.current_file(), self.current_line()));
                            }
                            let r = Value::from_i64(perl_mod_i64(va, vb), &mut self.heap);
                            self.set_reg_owned(base, dst, r);
                        }
                    }
                    Op::Pow { dst, a, b } => {
                        let va_v = self.regs[base + a as usize];
                        let vb_v = self.regs[base + b as usize];
                        if !self.overloads.is_empty() {
                            if let Some(res) = self.call_binop_overload(va_v, vb_v, "**") {
                                let rv = res?;
                                self.set_reg_owned(base, dst, rv);
                                return Ok(());
                            }
                        }
                        let va = if !self.overloads.is_empty() && self.is_overloaded(va_v) { self.overload_to_f64(va_v)? } else { va_v.to_f64(&self.heap) };
                        let vb = if !self.overloads.is_empty() && self.is_overloaded(vb_v) { self.overload_to_f64(vb_v)? } else { vb_v.to_f64(&self.heap) };
                        let r = self.num_to_value(va.powf(vb));
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::Neg { dst, src } => {
                        let v = self.regs[base + src as usize];
                        if !self.overloads.is_empty() {
                            if let Some(res) = self.call_unary_overload(v, "neg") {
                                let rv = res?;
                                self.set_reg_owned(base, dst, rv);
                                return Ok(());
                            }
                        }
                        if let Some(i) = v.as_inline_int() {
                            self.set_reg_owned(base, dst, Value::from_i48_unchecked(-i));
                        } else {
                            let f = if !self.overloads.is_empty() && self.is_overloaded(v) { self.overload_to_f64(v)? } else { v.to_f64(&self.heap) };
                            self.set_reg_owned(base, dst, Value::from_f64(-f));
                        }
                    }
                    Op::Pos { dst, src } => {
                        let v = self.regs[base + src as usize];
                        self.set_reg(base, dst, v);
                    }
                    Op::Inc { reg } => {
                        let v = self.regs[base + reg as usize];
                        if let Some(i) = v.as_inline_int() {
                            if i < INT48_MAX {
                                self.regs[base + reg as usize] = Value::from_i48_unchecked(i + 1);
                                return Ok(());
                            }
                        }
                        if v.is_undef() {
                            self.regs[base + reg as usize] = Value::ONE;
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
                            }
                        }
                        let r = self.num_to_value(v.to_f64(&self.heap) + 1.0);
                        self.set_reg_owned(base, reg, r);
                    }
                    Op::Dec { reg } => {
                        let v = self.regs[base + reg as usize];
                        if let Some(i) = v.as_inline_int() {
                            if i > INT48_MIN {
                                self.regs[base + reg as usize] = Value::from_i48_unchecked(i - 1);
                                return Ok(());
                            }
                        }
                        let r = self.num_to_value(v.to_f64(&self.heap) - 1.0);
                        self.set_reg_owned(base, reg, r);
                    }
                    Op::Concat { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        let fid = self.frames[self.frames.len() - 1].func_id as usize;
                        let va = self.subs[fid].const_str_vals[str_idx as usize];
                        let vb = self.regs[base + src as usize];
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
                        let dst_v = self.regs[base + dst as usize];
                        let src_v = self.regs[base + src as usize];
                        if let Some(res) = self.try_concat_overload(dst_v, src_v) {
                            let nv = res?;
                            self.set_reg_owned(base, dst, nv);
                            return Ok(());
                        }
                        let sb = src_v
                            .to_perl_string(&self.heap, &self.interner)
                            .into_owned();
                        if let Some(id) = dst_v.as_heap() {
                            if self.heap.rc_of(id) == 1 {
                                let old_cap = if let Some(HeapObj::Str(ref mut s)) = self.heap.get_mut(id) {
                                    let oc = s.capacity();
                                    s.push_str(&sb);
                                    Some((oc, s.capacity()))
                                } else {
                                    None
                                };
                                if let Some((oc, nc)) = old_cap {
                                    self.ascii_str_cache = None;
                                    self.heap.update_str_bytes(oc, nc);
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
                        let dst_v = self.regs[base + dst as usize];
                        if dst_v.is_undef() || (0..c).any(|i| self.regs[base + s + i].is_undef()) {
                            let fidx = self.frames.len() - 1;
                            self.emit_uninit_concat_warning(fidx)?;
                        }
                        if !self.overloads.is_empty()
                            && (self.is_overloaded(dst_v)
                                || (0..c).any(|i| self.is_overloaded(self.regs[base + s + i])))
                        {
                            let mut acc = dst_v;
                            self.heap.retain(acc);
                            for i in 0..c {
                                let rhs = self.regs[base + s + i];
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
                            let v = self.regs[base + s + i];
                            suffix.push_str(&v.to_perl_string(&self.heap, &self.interner));
                        }
                        if let Some(did) = dst_v.as_heap() {
                            if self.heap.rc_of(did) == 1 {
                                if let Some(HeapObj::Str(ref mut ds)) = self.heap.get_mut(did) {
                                    let old_cap = ds.capacity();
                                    ds.push_str(&suffix);
                                    let new_cap = ds.capacity();
                                    self.heap.update_str_bytes(old_cap, new_cap);
                                    self.ascii_str_cache = None;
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
                            && (0..c).any(|i| self.is_overloaded(self.regs[base + s + i]))
                        {
                            let mut acc = self.regs[base + s];
                            self.heap.retain(acc);
                            for i in 1..c {
                                let rhs = self.regs[base + s + i];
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
                        if (0..c).any(|i| self.regs[base + s + i].is_undef()) {
                            let fidx = self.frames.len() - 1;
                            self.emit_uninit_concat_warning(fidx)?;
                        }
                        let mut out = String::new();
                        for i in 0..c {
                            let v = self.regs[base + s + i];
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
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        if !self.overloads.is_empty() {
                            if let Some(res) = self.call_binop_overload(va, vb, "x") {
                                let rv = res?;
                                self.set_reg_owned(base, dst, rv);
                                return Ok(());
                            }
                        }
                        let sa = if !self.overloads.is_empty() && self.is_overloaded(va) {
                            self.overload_to_perl_string(va)?
                        } else {
                            va.to_perl_string(&self.heap, &self.interner).into_owned()
                        };
                        let raw_n = vb.to_i64(&self.heap);
                        if raw_n < 0 {
                            let fidx = self.frames.len() - 1;
                            let warn_on = (self.frames[fidx].warnings_mask & warn_flags::MISC) != 0
                                || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
                            if warn_on {
                                let msg = format!(
                                    "Negative repeat count does nothing at {} line {}.\n",
                                    self.current_file(),
                                    self.current_line()
                                );
                                self.emit_runtime_warning(msg)?;
                            }
                        }
                        let n = raw_n.max(0) as usize;
                        let nv = self.heap.alloc_str(sa.repeat(n));
                        self.set_reg_owned(base, dst, nv);
                    }

                    // Comparisons (classic Perl true=1, false="")
                    Op::NumEq { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        } else {
                            let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                            let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                            fa == fb
                        };
                        self.set_reg_owned(base, dst, if eq { Value::ONE } else { Value::FALSE });
                    }
                    Op::NumNe { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        } else {
                            let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                            let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                            fa != fb
                        };
                        self.set_reg_owned(base, dst, if ne { Value::ONE } else { Value::FALSE });
                    }
                    Op::NumLt { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        } else {
                            let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                            let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                            fa < fb
                        };
                        self.set_reg_owned(base, dst, if lt { Value::ONE } else { Value::FALSE });
                    }
                    Op::NumLe { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        } else {
                            let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                            let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                            fa <= fb
                        };
                        self.set_reg_owned(base, dst, if le { Value::ONE } else { Value::FALSE });
                    }
                    Op::NumGt { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        } else {
                            let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                            let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                            fa > fb
                        };
                        self.set_reg_owned(base, dst, if gt { Value::ONE } else { Value::FALSE });
                    }
                    Op::NumGe { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        } else {
                            let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                            let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                            fa >= fb
                        };
                        self.set_reg_owned(base, dst, if ge { Value::ONE } else { Value::FALSE });
                    }
                    Op::NumCmp { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        if !self.overloads.is_empty() {
                            if let Some(res) = self.call_binop_overload(va, vb, "<=>") {
                                let rv = res?;
                                self.set_reg_owned(base, dst, rv);
                                return Ok(());
                            }
                        }
                        let fa = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_to_f64(va)? } else { va.to_f64(&self.heap) };
                        let fb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_to_f64(vb)? } else { vb.to_f64(&self.heap) };
                        let out = if fa.is_nan() || fb.is_nan() {
                            Value::UNDEF
                        } else if fa < fb {
                            Value::from_i48_unchecked(-1)
                        } else if fa > fb {
                            Value::from_i48_unchecked(1)
                        } else {
                            Value::ZERO
                        };
                        self.set_reg_owned(base, dst, out);
                    }
                    Op::ConcatBytes { dst, a, b } => {
                        let sa = self.regs[base + a as usize].to_perl_string(&self.heap, &self.interner);
                        let sb = self.regs[base + b as usize].to_perl_string(&self.heap, &self.interner);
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
                        let sa = self.regs[base + a as usize].to_perl_string(&self.heap, &self.interner);
                        let sb = self.regs[base + b as usize].to_perl_string(&self.heap, &self.interner);
                        let eq = perl_raw_bytes(&sa) == perl_raw_bytes(&sb);
                        self.set_reg_owned(base, dst, if eq { Value::ONE } else { Value::FALSE });
                    }
                    Op::PushLvalueElem { target, key, is_hash } => {
                        let mut tv = self.regs[base + target as usize];
                        let kv = self.regs[base + key as usize];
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
                        if let Some(cid) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
                            self.heap.retain_id(cid);
                            self.heap.retain(kv);
                            let eid = self.heap.alloc(HeapObj::LvalueElem { container: cid, key: kv, is_hash });
                            self.list_buf.push(Value::from_heap(eid));
                        } else {
                            self.heap.retain(Value::UNDEF);
                            self.list_buf.push(Value::UNDEF);
                        }
                    }
                    Op::StrEq { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        let sa_flag = va.is_small_str() || matches!(va.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                        let sb_flag = vb.is_small_str() || matches!(vb.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                        if sa_flag && sb_flag {
                            let sa = va.to_perl_string(&self.heap, &self.interner);
                            let sb = vb.to_perl_string(&self.heap, &self.interner);
                            let res = crate::value::perl_str_bitwise(0, &sa, &sb);
                            let rv = self.heap.alloc_str_val(&res);
                            self.set_reg_owned(base, dst, rv);
                        } else {
                            let r = Value::from_i64(va.to_i64(&self.heap) & vb.to_i64(&self.heap), &mut self.heap);
                            self.set_reg_owned(base, dst, r);
                        }
                    }
                    Op::BitOr { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        let sa_flag = va.is_small_str() || matches!(va.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                        let sb_flag = vb.is_small_str() || matches!(vb.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                        if sa_flag && sb_flag {
                            let sa = va.to_perl_string(&self.heap, &self.interner);
                            let sb = vb.to_perl_string(&self.heap, &self.interner);
                            let res = crate::value::perl_str_bitwise(1, &sa, &sb);
                            let rv = self.heap.alloc_str_val(&res);
                            self.set_reg_owned(base, dst, rv);
                        } else {
                            let r = Value::from_i64(va.to_i64(&self.heap) | vb.to_i64(&self.heap), &mut self.heap);
                            self.set_reg_owned(base, dst, r);
                        }
                    }
                    Op::BitXor { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        let sa_flag = va.is_small_str() || matches!(va.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                        let sb_flag = vb.is_small_str() || matches!(vb.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                        if sa_flag && sb_flag {
                            let sa = va.to_perl_string(&self.heap, &self.interner);
                            let sb = vb.to_perl_string(&self.heap, &self.interner);
                            let res = crate::value::perl_str_bitwise(2, &sa, &sb);
                            let rv = self.heap.alloc_str_val(&res);
                            self.set_reg_owned(base, dst, rv);
                        } else {
                            let r = Value::from_i64(va.to_i64(&self.heap) ^ vb.to_i64(&self.heap), &mut self.heap);
                            self.set_reg_owned(base, dst, r);
                        }
                    }
                    Op::BitNot { dst, src } => {
                        let vs = self.regs[base + src as usize];
                        let s_flag = vs.is_small_str() || matches!(vs.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_)));
                        if s_flag {
                            let sa = vs.to_perl_string(&self.heap, &self.interner);
                            let res = crate::value::perl_str_bitwise(3, &sa, "");
                            let rv = self.heap.alloc_str_val(&res);
                            self.set_reg_owned(base, dst, rv);
                        } else {
                            let r = Value::from_i64(!vs.to_i64(&self.heap), &mut self.heap);
                            self.set_reg_owned(base, dst, r);
                        }
                    }
                    Op::Shl { dst, a, b } => {
                        let r = Value::from_i64(self.regs[base + a as usize].to_i64(&self.heap).wrapping_shl(self.regs[base + b as usize].to_i64(&self.heap) as u32), &mut self.heap);
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::Shr { dst, a, b } => {
                        let r = Value::from_i64(self.regs[base + a as usize].to_i64(&self.heap).wrapping_shr(self.regs[base + b as usize].to_i64(&self.heap) as u32), &mut self.heap);
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::Not { dst, src } => {
                        let v = self.regs[base + src as usize];
                        let t = if !self.overloads.is_empty() && self.is_overloaded(v) {
                            self.overload_is_truthy(v)?
                        } else {
                            v.is_truthy(&self.heap)
                        };
                        self.set_reg_owned(base, dst, if !t { Value::ONE } else { Value::FALSE });
                    }
                    Op::IsDefined { dst, src } => {
                        let sv = self.regs[base + src as usize];
                        let d = if let Some(vid) = sv.as_heap() {
                            if let Some(HeapObj::WeakRef(tid, gen)) = self.heap.get(vid) {
                                self.heap.is_alive_gen(*tid, *gen)
                            } else {
                                true
                            }
                        } else {
                            sv.is_defined(&self.heap)
                        };
                        self.set_reg_owned(base, dst, if d { Value::ONE } else { Value::FALSE });
                    }
                    Op::Xor { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        let ba = if !self.overloads.is_empty() && self.is_overloaded(va) { self.overload_is_truthy(va)? } else { va.is_truthy(&self.heap) };
                        let bb = if !self.overloads.is_empty() && self.is_overloaded(vb) { self.overload_is_truthy(vb)? } else { vb.is_truthy(&self.heap) };
                        self.set_reg_owned(base, dst, if ba ^ bb { Value::ONE } else { Value::FALSE });
                    }

                    // Control flow
                    Op::Jump { target } => {
                        self.frames[fidx].ip = target as usize;
                    }
                    Op::JumpIfTrue { cond, target } => {
                        let v = self.regs[base + cond as usize];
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
                        let v = self.regs[base + cond as usize];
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
                        if self.regs[base + cond as usize].is_defined(&self.heap) {
                            self.frames[fidx].ip = target as usize;
                        }
                    }
                    Op::JumpUnlessNumCmp { cmp, a, b, target } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        let next = self.regs[base + idx as usize].to_f64(&self.heap) + step as f64;
                        let lim = self.regs[base + limit as usize].to_f64(&self.heap);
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
                        let idx = self.regs[base + idx_reg as usize].as_inline_int().unwrap_or(0) as usize;
                        let mut arr_v = self.regs[base + list_arr as usize];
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
                            if let Some(&tie_obj) = self.tied_arrays.get(&tid) {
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
                        let ov = self.regs[base + obj as usize];
                        if let Some(tid) = ov.as_blessable_or_target(&self.heap) {
                            self.heap.set_blessed(tid, Some(pkg));
                        }
                        self.heap.retain(ov);
                        self.set_reg_owned(base, dst, ov);
                    }
                    Op::MakeClosure { dst, proto_idx } => {
                        let sub_id = self.subs[fid].sub_protos[proto_idx as usize];
                        let descs = self.subs[sub_id as usize].upvalues.clone();
                        let mut upvals = Vec::with_capacity(descs.len());
                        for d in descs {
                            let uid = if d.is_local {
                                let v = self.regs[base + d.index as usize];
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
                            } else {
                                let id = self.frames[fidx].upvalues[d.index as usize];
                                self.heap.retain_id(id);
                                id
                            };
                            upvals.push(uid);
                        }
                        let pkg = self.frames[fidx].package;
                        let cid = self.heap.alloc(HeapObj::Closure {
                            func_id: sub_id,
                            upvalues: upvals,
                            package: pkg,
                        });
                        self.set_reg_owned(base, dst, Value::from_heap(cid));
                    }
                    Op::CallNamed { dst, name, pkg, ctx } => {
                        let eff_ctx = self.effective_call_ctx(fidx, ip, dst, ctx);
                        self.ensure_builtin_pkg_loaded(pkg);
                        if let Some(code_val) = self
                            .find_sub_in_pkg(pkg, name)
                            .or_else(|| self.find_sub_in_pkg(SymId::MAIN, name))
                        {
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
                        }
                        let args = std::mem::take(&mut self.list_buf);
                        let res = self.call_named_sub(pkg, name, args, eff_ctx)?;
                        self.set_reg_owned(base, dst, res);
                    }
                    Op::CallValue { dst, callee, ctx } => {
                        let cv = self.regs[base + callee as usize];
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
                            last_ret = ret_v;
                            host_return = true;
                            return Ok(());
                        }
                    }
                    Op::CallBuiltin { dst, id, fh_reg, ctx } => {
                        let bid = BuiltinId::from_u16(id).unwrap();
                        let eff_ctx = self.effective_call_ctx(fidx, ip, dst, ctx);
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
                            let v = self.regs[base + src as usize];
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
                        last_ret = val;
                        if popped.return_to_host {
                            host_return = true;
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
                        let rx = self.get_or_compile_sub_regex(fid, rx_idx)?;
                        if let RegexBackend::CodeEval { ref code } = rx.backend {
                            let code = code.clone();
                            let pkg = self.frames[fidx].package;
                            let efid = self.compile_eval_str(&code, pkg)?;
                            self.exec_func(efid, Vec::new(), Vec::new(), Context::Void)?;
                            let hit = !negated;
                            let rv = if hit { Value::ONE } else { self.heap.alloc_str(String::new()) };
                            self.set_reg_owned(base, dst, rv);
                            return Ok(());
                        }
                        let tv = self.regs[base + target as usize];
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
                                None,
                            );
                            if let Some(info) = info_opt {
                                self.apply_match_info(info);
                            }
                            if matched ^ negated {
                                Value::ONE
                            } else {
                                self.heap.alloc_str_val("")
                            }
                        };
                        self.set_reg_owned(base, dst, res);
                    }
                    Op::MatchRegexDyn { dst, target, pat_reg, flags_str, negated, ctx } => {
                        self.exec_match_regex_dyn_op(fidx, fid, ip, base, dst, target, pat_reg, flags_str, negated, ctx)?;
                    }
                    Op::SetPos { dst, target, pos_reg } => {
                        let pv = self.regs[base + pos_reg as usize];
                        let tv = self.regs[base + target as usize];
                        let cur_ip = ip.saturating_sub(1);
                        let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv);
                        if !pv.is_defined(&self.heap) {
                            self.pos_map.remove(&pkey);
                            self.set_reg_owned(base, dst, Value::UNDEF);
                        } else {
                            let mut p = pv.to_i64(&self.heap);
                            let len = tv.to_perl_string(&self.heap, &self.interner).len() as i64;
                            if p < 0 { p += len; }
                            let clamped = p.clamp(0, len) as usize;
                            let sig = self.val_pos_sig(tv);
                            self.pos_map.insert(pkey, (clamped, sig));
                            self.set_reg_owned(base, dst, Value::from_i48_unchecked(clamped as i64));
                        }
                    }
                    Op::GetPos { dst, target } => {
                        let tv = self.regs[base + target as usize];
                        let cur_ip = ip.saturating_sub(1);
                        let pkey = self.resolve_pos_key(fidx, cur_ip, target, tv);
                        let sig = self.val_pos_sig(tv);
                        let out = match self.pos_map.get_copied(&pkey) {
                            Some((p, saved_sig)) if saved_sig == sig => Value::from_i48_unchecked(p as i64),
                            _ => Value::UNDEF,
                        };
                        self.set_reg_owned(base, dst, out);
                    }
                    Op::MakeQr { dst, rx_idx } => {
                        let rx = self.get_or_compile_sub_regex(fid, rx_idx)?;
                        let id = self.heap.alloc(HeapObj::Regex(rx));
                        self.set_reg_owned(base, dst, Value::from_heap(id));
                    }
                    Op::MakeQrDyn { dst, pat_reg, flags_str } => {
                        let rx = self.resolve_dyn_regex(fid, base, pat_reg, flags_str)?;
                        let id = self.heap.alloc(HeapObj::Regex(rx));
                        self.set_reg_owned(base, dst, Value::from_heap(id));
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
                        self.exec_qx_op(base, dst, cmd_reg, ctx);
                    }
                    Op::FileTest { dst, flag, operand } => {
                        self.exec_file_test_op(base, dst, flag, operand);
                    }
                    Op::PushTry { catch_target, dst } => {
                        self.exec_push_try_op(fidx, fid, ip, catch_target, dst);
                    }
                    Op::PopTry => {
                        self.try_stack.pop();
                    }
                    Op::EvalString { dst, src, ctx, env_idx, is_bytes } => {
                        self.exec_eval_string_op(fidx, fid, ip, base, dst, src, ctx, env_idx, is_bytes)?;
                    }
                    Op::SmartMatch { dst, topic, pat } => {
                        let tv = self.regs[base + topic as usize];
                        let pv = self.regs[base + pat as usize];
                        let matched = self.eval_smartmatch(tv, pv)?;
                        self.set_reg_owned(base, dst, if matched { Value::ONE } else { Value::FALSE });
                    }
                    Op::DoFile { dst, path_reg, .. } => {
                        self.exec_do_file_op(fidx, base, dst, path_reg)?;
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
                }
                if self.has_sig_handlers && crate::platform::has_pending_signals() {
                    self.dispatch_pending_signals()?;
                }
                Ok(())
            })();

            if host_return {
                return Ok(last_ret);
            }
            if let Err(err) = step_res {
                if err.starts_with("\x00EXIT:") {
                    return Err(err);
                }
                if let Some(rest) = err.strip_prefix("\x00LOOPCTL:") {
                    if let Some((fi_s, ip_s)) = rest.split_once(':') {
                        if let (Ok(target_fi), Ok(target_ip)) = (fi_s.parse::<usize>(), ip_s.parse::<usize>()) {
                            if target_fi >= stop_depth {
                                let target_depth = target_fi + 1;
                                while self.frames.len() > target_depth {
                                    self.pop_frame();
                                }
                                while let Some(tf_ref) = self.try_stack.last() {
                                    if tf_ref.frame_depth > target_depth {
                                        self.try_stack.pop();
                                    } else if tf_ref.frame_depth == target_depth
                                        && (target_ip < tf_ref.push_ip || target_ip >= tf_ref.catch_ip)
                                    {
                                        let tf = self.try_stack.pop().unwrap();
                                        self.unwind_eval_regs(&tf);
                                        self.local_marks.truncate(tf.local_marks_len);
                                        self.restore_locals_to(tf.local_undo_mark);
                                    } else {
                                        break;
                                    }
                                }
                                self.frames[target_fi].ip = target_ip;
                                continue;
                            }
                        }
                    }
                    return Err(err);
                }
                // Check for enclosing `eval { ... }` try handler inside this run_loop
                if let Some(tf) = self.try_stack.last() {
                    if tf.frame_depth > stop_depth {
                        let tf = self.try_stack.pop().unwrap();
                        while self.frames.len() > tf.frame_depth {
                            self.pop_frame();
                        }
                        self.unwind_eval_regs(&tf);
                        self.local_marks.truncate(tf.local_marks_len);
                        self.restore_locals_to(tf.local_undo_mark);
                        if let Some(obj) = self.pending_die_obj.take() {
                            self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, obj);
                            self.heap.release(obj);
                        } else {
                            let err_val = self.heap.alloc_str(err);
                            self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, err_val);
                            self.heap.release(err_val);
                        }
                        let cur_base = self.frames.last().unwrap().base_reg;
                        self.set_reg_owned(cur_base, tf.dst_reg, Value::UNDEF);
                        self.frames.last_mut().unwrap().ip = tf.catch_ip;
                        continue;
                    }
                }
                return Err(err);
            }
        }
    }

    fn get_or_compile_sub_regex(&mut self, fid: usize, rx_idx: u16) -> VmResult<Rc<CompiledRegex>> {
        if let Some(ref rx) = self.subs[fid].regexes[rx_idx as usize] {
            return Ok(Rc::clone(rx));
        }
        let (pat, flags_s) = self.subs[fid].regex_specs[rx_idx as usize].clone();
        let rx = Rc::new(CompiledRegex::compile_static(&pat, RegexFlags::from_str(&flags_s))?);
        self.subs[fid].regexes[rx_idx as usize] = Some(Rc::clone(&rx));
        Ok(rx)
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
                self.record_match(text, last);
            }
            return Value::from_i48_unchecked(count);
        }

        let start = if rx.flags.global {
            if let Some((k, sig)) = pos_info {
                match self.pos_map.get_copied(&k) {
                    Some((p, saved_sig)) if saved_sig == sig => p.min(text.len()),
                    _ => 0,
                }
            } else {
                self.last_match_pos.min(text.len())
            }
        } else {
            0
        };
        if let Some(m) = rx.find_from(text, start) {
            self.record_match(text, &m);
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
            if ctx == Context::List && !negated {
                self.list_buf.clear();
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
                self.list_buf.clear();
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
    fn emit_runtime_warning(&mut self, msg: String) -> VmResult<()> {
        if self.has_sig_handlers {
            let warn_cb = if let Some(HeapObj::Hash(m)) = self.heap.get(self.sig_hash_id) {
                m.get_str("__WARN__").unwrap_or(Value::UNDEF)
            } else {
                Value::UNDEF
            };
            if warn_cb
                .as_heap()
                .and_then(|id| self.heap.get(id))
                .map(|o| matches!(o, HeapObj::Closure { .. }))
                .unwrap_or(false)
            {
                let mv = self.heap.alloc_str(msg);
                self.heap.retain(warn_cb);
                let cr = self.call_value(warn_cb, vec![mv], Context::Void);
                self.heap.release(warn_cb);
                self.heap.release(mv);
                cr?;
                return Ok(());
            }
        }
        let _ = self.write_stderr(msg.as_bytes());
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn emit_uninit_concat_warning(&mut self, fidx: usize) -> VmResult<()> {
        let warn_on = (self.frames[fidx].warnings_mask & warn_flags::UNINITIALIZED) != 0
            || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
        if !warn_on {
            return Ok(());
        }
        let msg = format!(
            "Use of uninitialized value in concatenation (.) or string at {} line {}.\n",
            self.current_file(),
            self.current_line()
        );
        self.emit_runtime_warning(msg)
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

    fn apply_match_info(&mut self, info: MatchInfo) {
        if let Some((pre, m_str, post)) = info.amp_vars {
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
        }
        if let Some((ref starts, ref ends)) = info.offsets {
            self.set_match_offset_arrays(starts, ends);
        }
        if self.uses_match_vars {
            if let Some(lp) = self.last_captures.last_valid_val(&mut self.heap) {
                self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, lp);
                self.heap.release(lp);
            }
        }
        if !info.named.is_empty() {
            self.apply_named_captures(&info.named);
        }
    }

    fn record_match(&mut self, text: &str, m: &crate::regex_engine::MatchResult) {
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

            let (starts, ends) = spans_to_char_offsets(text, m.full_span, &m.captures);
            self.set_match_offset_arrays(&starts, &ends);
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
                }
            }
        } else {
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
                    self.record_match(text, &m);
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
                            self.record_match(text, &m);
                        } else {
                            let m = crate::regex_engine::MatchResult {
                                full_span: (s, e),
                                captures: Vec::new(),
                                named: Vec::new(),
                            };
                            self.record_match(text, &m);
                        }
                    }
                    return (out, count);
                }
            }
            if let crate::regex_engine::RegexBackend::Fast(re) = &rx.backend {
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
                        self.record_match(text, &m);
                    } else {
                        let m = crate::regex_engine::MatchResult {
                            full_span: (s, e),
                            captures: Vec::new(),
                            named: Vec::new(),
                        };
                        self.record_match(text, &m);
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
            self.record_match(text, &m);
        }
        (out, count)
    }

    fn exec_subst_eval(&mut self, rx: &CompiledRegex, text: &str, eval_fid: u32, upvals: &[GcId]) -> VmResult<(String, usize)> {
        let mut out = String::with_capacity(text.len());
        let mut pos = 0usize;
        let mut count = 0usize;

        loop {
            let Some(m) = rx.find_from(text, pos) else {
                break;
            };
            self.record_match(text, &m);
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
        let tv = self.regs[base + target as usize];
        let indices = std::mem::take(&mut self.list_buf);
        let ov_opt = self.resolve_overload_container(tv, is_hash)?;
        let tgt = ov_opt.unwrap_or(tv);
        let tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        if let Some(id) = tid {
            for idx_v in indices {
                if is_hash {
                    let val = if let Some(&tie_obj) = self.tied_hashes.get(&id) {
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
                    let val = if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
        let mut tv = self.regs[base + target as usize];
        let keys_v = self.regs[base + keys_arr as usize];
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
        let tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let mut out_vals = if ctx == Context::List { Vec::with_capacity(keys.len()) } else { Vec::new() };
        if let Some(id) = tid {
            for (i, &kv) in keys.iter().enumerate() {
                let vv = rhs_vals.get(i).copied().unwrap_or(Value::UNDEF);
                if ctx == Context::List {
                    self.heap.retain(vv);
                    out_vals.push(vv);
                }
                if is_hash {
                    if let Some(&tie_obj) = self.tied_hashes.get(&id) {
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[kv, vv], Context::Void) {
                            let r = res?;
                            self.heap.release(r);
                        }
                        continue;
                    }
                    let k = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                    if id == self.sig_hash_id {
                        self.sync_sig_entry(&k, vv);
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
                    if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
        let tv = self.regs[base + target as usize];
        let indices = std::mem::take(&mut self.list_buf);
        let ov_opt = self.resolve_overload_container(tv, is_hash)?;
        let tgt = ov_opt.unwrap_or(tv);
        let tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let mut out_vals = Vec::with_capacity(indices.len() * if is_kv { 2 } else { 1 });
        if let Some(id) = tid {
            let mut any_array_deleted = false;
            for idx_v in indices {
                if is_hash {
                    let del_val = if let Some(&tie_obj) = self.tied_hashes.get(&id) {
                        match self.call_tied_container_method(tie_obj, SymId::DELETE_METHOD, &[idx_v], Context::Scalar) {
                            Some(res) => res?,
                            None => Value::UNDEF,
                        }
                    } else {
                        let k = idx_v.to_perl_string(&self.heap, &self.interner).into_owned();
                        if id == self.sig_hash_id {
                            self.sync_sig_entry(&k, Value::UNDEF);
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
                    let del_val = if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
        let v = self.regs[base + src as usize];
        if sigil == GlobalSigil::Scalar {
            if pkg == SymId::MAIN && name == SymId::IRS {
                self.validate_irs(v)?;
            }
            let cid = self.ensure_global_scalar_cell(pkg, name);
            self.invalidate_pos_cell(cid);
            if !self.tied_scalars.is_empty() {
                self.write_cell_maybe_tied(cid, v)?;
            } else {
                if !(pkg == SymId::MAIN && name == SymId::UNDERSCORE) && !(pkg == SymId::MAIN && name == SymId::IRS) {
                    self.record_scalar_ic4(pkg, name, cid);
                }
                self.heap.cell_set(cid, v);
            }
        } else if sigil == GlobalSigil::Glob {
            self.assign_glob_value(pkg, name, v);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_save_local_elem_op(&mut self, base: usize, target: Reg, key: Reg, is_hash: bool) {
        let tv = self.regs[base + target as usize];
        let kv = self.regs[base + key as usize];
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
    }

    #[cold]
    #[inline(never)]
    fn exec_assign_list_to_array_op(&mut self, base: usize, dst: Reg) -> VmResult<()> {
        self.list_written = false;
        let items = std::mem::take(&mut self.list_buf);
        let tv = self.regs[base + dst as usize];
        if let Some(id) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
            if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
            if self.list_buf.is_empty() && old.capacity() >= self.list_buf.capacity() {
                self.list_buf = old;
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
    fn exec_assign_list_to_hash_op(&mut self, base: usize, dst: Reg) -> VmResult<()> {
        self.list_written = false;
        let items = std::mem::take(&mut self.list_buf);
        let tv = self.regs[base + dst as usize];
        if let Some(id) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
            if let Some(&tie_obj) = self.tied_hashes.get(&id) {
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
            let mut map = PerlHash::new();
            let mut i = 0;
            while i < items.len() {
                let k = items[i].to_perl_string(&self.heap, &self.interner);
                let v = items.get(i + 1).copied().unwrap_or(Value::UNDEF);
                if id == self.sig_hash_id {
                    let ks = k.into_owned();
                    self.sync_sig_entry(&ks, v);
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
        let pkg = self.frames[fidx].package;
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
        let s = self.regs[base + src as usize].to_perl_string(&self.heap, &self.interner).into_owned();
        self.case_buf.push((None, s));
    }

    #[cold]
    #[inline(never)]
    fn exec_split_space_to_array_op(&mut self, base: usize, dst_arr: Reg, src_str: Reg) {
        let arr_v = self.regs[base + dst_arr as usize];
        let str_v = self.regs[base + src_str as usize];
        let Some(arr_id) = arr_v.as_heap() else {
            return;
        };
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
        let mut vec = if let Some(HeapObj::Array(a)) = self.heap.get_mut(arr_id) {
            std::mem::take(a)
        } else {
            Vec::new()
        };
        for old in vec.drain(..) {
            if old.is_heap() {
                self.heap.release(old);
            }
        }
        let sl = bytes.len();
        let mut i = 0usize;
        while i < sl {
            while i < sl && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
                i += 1;
            }
            if i >= sl {
                break;
            }
            let start = i;
            while i < sl && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
                i += 1;
            }
            let tok = unsafe { std::str::from_utf8_unchecked(&bytes[start..i]) };
            let sv = self.heap.alloc_str_val(tok);
            vec.push(sv);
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
    }

    #[cold]
    #[inline(never)]
    fn exec_split_lit_to_array_op(&mut self, fid: usize, base: usize, dst_arr: Reg, src_str: Reg, sep_idx: u16) {
        let arr_v = self.regs[base + dst_arr as usize];
        let str_v = self.regs[base + src_str as usize];
        let Some(arr_id) = arr_v.as_heap() else {
            return;
        };
        let sep = self.subs[fid].const_strs[sep_idx as usize].clone();
        let text = str_v.to_perl_string(&self.heap, &self.interner).into_owned();
        let mut vec = if let Some(HeapObj::Array(a)) = self.heap.get_mut(arr_id) {
            std::mem::take(a)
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
        if let Some(HeapObj::Array(a)) = self.heap.get_mut(arr_id) {
            *a = vec;
        } else {
            for v in vec {
                if v.is_heap() {
                    self.heap.release(v);
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn exec_deref_op(&mut self, fidx: usize, base: usize, dst: Reg, src: Reg, sigil: GlobalSigil) -> VmResult<()> {
        let mut v = self.regs[base + src as usize];
        if matches!(sigil, GlobalSigil::Array | GlobalSigil::Hash) {
            if let Some(ov) = self.resolve_overload_container(v, sigil == GlobalSigil::Hash)? {
                self.set_reg_owned(base, dst, ov);
                if let Some(tid) = ov.as_ref_target(&self.heap).or_else(|| ov.as_heap()) {
                    self.set_reg(base, dst, Value::from_heap(tid));
                }
                return Ok(());
            }
        }
        if let Some(tid) = v.as_ref_target(&self.heap) {
            let out = match self.heap.get(tid) {
                Some(HeapObj::Glob(g)) => match sigil {
                    GlobalSigil::Scalar => g.scalar.map(|sc| self.heap.cell_get(sc)).unwrap_or(Value::UNDEF),
                    GlobalSigil::Array => g.array.map(Value::from_heap).unwrap_or(Value::UNDEF),
                    GlobalSigil::Hash => g.hash.map(Value::from_heap).unwrap_or(Value::UNDEF),
                    GlobalSigil::Code => g.code.unwrap_or(Value::UNDEF),
                    GlobalSigil::Glob => Value::from_heap(tid),
                },
                Some(HeapObj::ScalarCell(inner)) if sigil == GlobalSigil::Scalar => *inner,
                Some(HeapObj::Regex(_)) if sigil == GlobalSigil::Scalar => {
                    self.regex_scalars.get(&tid).copied().unwrap_or(Value::UNDEF)
                }
                _ => Value::from_heap(tid),
            };
            self.set_reg(base, dst, out);
        } else if sigil == GlobalSigil::Glob {
            if v.as_heap().and_then(|id| self.heap.get(id)).map(|o| matches!(o, HeapObj::Glob(_))).unwrap_or(false) {
                self.set_reg(base, dst, v);
            } else {
                let ns = v.to_perl_string(&self.heap, &self.interner).into_owned();
                let cur_pkg = self.frames[fidx].package;
                let (gpkg, gsym) = if let Some(pos) = ns.rfind("::") {
                    let p = &ns[..pos];
                    let s = &ns[pos + 2..];
                    (if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) }, self.interner.intern(s))
                } else {
                    (cur_pkg, self.interner.intern(&ns))
                };
                let gid = self.get_or_create_glob(gpkg, gsym);
                self.set_reg(base, dst, Value::from_heap(gid));
            }
        } else if v.as_heap().and_then(|id| self.heap.get(id)).map(|o| matches!(o, HeapObj::Glob(_))).unwrap_or(false) {
            let id = v.as_heap().unwrap();
            let out = match self.heap.get(id) {
                Some(HeapObj::Glob(g)) => match sigil {
                    GlobalSigil::Scalar => g.scalar.map(|sc| self.heap.cell_get(sc)).unwrap_or(Value::UNDEF),
                    GlobalSigil::Array => g.array.map(Value::from_heap).unwrap_or(Value::UNDEF),
                    GlobalSigil::Hash => g.hash.map(Value::from_heap).unwrap_or(Value::UNDEF),
                    GlobalSigil::Code => g.code.unwrap_or(Value::UNDEF),
                    GlobalSigil::Glob => Value::from_heap(id),
                },
                _ => Value::UNDEF,
            };
            self.set_reg(base, dst, out);
        } else if sigil == GlobalSigil::Scalar {
            if let Some(id) = v.as_heap().filter(|&id| matches!(self.heap.get(id), Some(HeapObj::Regex(_)))) {
                let out = self.regex_scalars.get(&id).copied().unwrap_or(Value::UNDEF);
                self.set_reg(base, dst, out);
            } else if !v.is_undef() {
                let ns = v.to_perl_string(&self.heap, &self.interner).into_owned();
                let cid = self.resolve_symbolic_scalar_cell(&ns);
                let out = self.heap.cell_get(cid);
                self.set_reg(base, dst, out);
            } else {
                self.set_reg_owned(base, dst, Value::UNDEF);
            }
        } else {
            let _ = &mut v;
            self.set_reg_owned(base, dst, Value::UNDEF);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn resolve_dyn_regex(&mut self, fid: usize, base: usize, pat_reg: Reg, flags_str: u16) -> VmResult<Rc<CompiledRegex>> {
        let pv = self.regs[base + pat_reg as usize];
        let fs = self.subs[fid].const_strs[flags_str as usize].clone();
        if let Some(id) = pv.as_heap().filter(|id| matches!(self.heap.get(*id), Some(HeapObj::Regex(_)))) {
            let r = match self.heap.get(id) {
                Some(HeapObj::Regex(r)) => Rc::clone(r),
                _ => unreachable!(),
            };
            if fs.is_empty() {
                Ok(r)
            } else {
                let merged = merge_regex_flags(r.flags, RegexFlags::from_str(&fs));
                self.regex_cache.get_or_compile(&r.pattern, merged)
            }
        } else {
            let pat = pv.to_perl_string(&self.heap, &self.interner).into_owned();
            self.regex_cache.get_or_compile(&pat, RegexFlags::from_str(&fs))
        }
    }

    #[cold]
    #[inline(never)]
    fn exec_index_delete_op(&mut self, base: usize, dst: Reg, target: Reg, key: Reg, is_hash: bool) -> VmResult<()> {
        let tv = self.regs[base + target as usize];
        let kv = self.regs[base + key as usize];
        let ov_opt = self.resolve_overload_container(tv, is_hash)?;
        let tgt = ov_opt.unwrap_or(tv);
        let tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let removed = if let Some(id) = tid {
            if is_hash {
                if let Some(&tie_obj) = self.tied_hashes.get(&id) {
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
                        self.sync_sig_entry(k_ref, Value::UNDEF);
                    }
                    if let Some(&stash_pkg) = self.stash_hashes.get(&id) {
                        let sym = self.interner.intern(k_ref);
                        if let Some(old_gid) = self.stashes.remove(&(stash_pkg, sym)) {
                            self.heap.release_id(old_gid);
                            self.isa_epoch += 1;
                        }
                    }
                    if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                        m.remove(k_ref).unwrap_or(Value::UNDEF)
                    } else {
                        Value::UNDEF
                    }
                }
            } else if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
        let tv = self.regs[base + target as usize];
        let indices = std::mem::take(&mut self.list_buf);
        let ov_opt = self.resolve_overload_container(tv, is_hash)?;
        let tgt = ov_opt.unwrap_or(tv);
        let tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        if let Some(id) = tid {
            for idx_v in indices {
                if is_hash {
                    if let Some(&tie_obj) = self.tied_hashes.get(&id) {
                        let item = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[idx_v], Context::Scalar) {
                            Some(res) => res?,
                            None => Value::UNDEF,
                        };
                        self.heap.release(idx_v);
                        self.list_buf.push(item);
                        continue;
                    }
                } else if let Some(&tie_obj) = self.tied_arrays.get(&id) {
                    let mut idx = idx_v.to_i64(&self.heap);
                    if idx < 0 {
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                            let rv = res?;
                            idx += rv.to_i64(&self.heap);
                            self.heap.release(rv);
                        }
                    }
                    let item = if idx >= 0 {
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
    fn exec_loop_ctl_non_local_op(
        &mut self,
        fidx: usize,
        fid: usize,
        ip: usize,
        stop_depth: usize,
        kind: u8,
        label: SymId,
    ) -> VmResult<bool> {
        let mut found: Option<(usize, u32)> = None;
        for fi in (0..self.frames.len()).rev() {
            let cf_fid = self.frames[fi].func_id as usize;
            let cf_ip = if fi == fidx { ip.saturating_sub(1) } else { self.frames[fi].ip.saturating_sub(1) } as u32;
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
        if let Some((target_fi, target_ip)) = found {
            if target_fi < stop_depth {
                return Err(format!("\x00LOOPCTL:{target_fi}:{target_ip}"));
            }
            if target_fi < fidx && !self.subs[fid].is_eval {
                let warn_on = (self.frames[fidx].warnings_mask & warn_flags::EXITING) != 0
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
        let lbl_name = if label == SymId::EMPTY {
            String::new()
        } else {
            format!(" \"{}\"", self.interner.resolve(label))
        };
        let kw = match kind { 0 => "last", 1 => "next", _ => "redo" };
        Err(format!("Label not found for \"{}\"{} at {} line {}.\n", kw, lbl_name, self.current_file(), self.current_line()))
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
        let inv = self.regs[base + invocant as usize];
        let eff_ctx = self.effective_call_ctx(fidx, ip, dst, ctx);
        let method_name_str = self.interner.resolve(method).to_owned();
        let next_can = !super_call && method_name_str == "next::can";
        let next_pkg_method: Option<(String, bool)> = if !super_call {
            if let Some(rest) = method_name_str.strip_prefix("NEXT::ACTUAL::") {
                Some((rest.to_owned(), true))
            } else if let Some(rest) = method_name_str.strip_prefix("NEXT::") {
                Some((rest.to_owned(), false))
            } else {
                None
            }
        } else {
            None
        };
        if !super_call && (method == self.next_method_sym || method == self.maybe_next_method_sym || next_can || next_pkg_method.is_some()) {
            let is_maybe = method == self.maybe_next_method_sym || matches!(next_pkg_method, Some((_, false)));
            if next_pkg_method.is_none() {
                let cur_sub = &self.subs[self.frames[fidx].func_id as usize];
                if self.interner.resolve(cur_sub.name).starts_with("__ANON") {
                    if is_maybe || next_can {
                        for a in self.list_buf.drain(..) { self.heap.release(a); }
                        self.set_reg_owned(base, dst, Value::UNDEF);
                        return Ok(());
                    }
                    return Err("No next::method context active (anonymous subroutine)\n".to_owned());
                }
            }
            let mctx = if let Some((ref target_m, _)) = next_pkg_method {
                let target_sym = self.interner.intern(target_m);
                let inv_pkg = inv
                    .as_blessable_or_target(&self.heap)
                    .and_then(|id| self.heap.blessed(id))
                    .unwrap_or_else(|| {
                        let s = inv.to_perl_string(&self.heap, &self.interner).into_owned();
                        self.interner.intern(&s)
                    });
                let cur_owner = self.frames.iter().rev().find_map(|fr| fr.method_ctx.map(|(_, _, o)| o))
                    .unwrap_or(self.frames[fidx].package);
                Some((inv_pkg, target_sym, cur_owner))
            } else {
                self.frames.iter().rev().find_map(|fr| fr.method_ctx).or_else(|| {
                    let inv_pkg = inv
                        .as_blessable_or_target(&self.heap)
                        .and_then(|id| self.heap.blessed(id))
                        .unwrap_or_else(|| {
                            let s = inv.to_perl_string(&self.heap, &self.interner).into_owned();
                            self.interner.intern(&s)
                        });
                    for fr in self.frames.iter().rev() {
                        let sub = &self.subs[fr.func_id as usize];
                        let sname = self.interner.resolve(sub.name);
                        if !sname.is_empty() && sname != "main" && !sname.starts_with("__ANON") {
                            return Some((inv_pkg, sub.name, sub.package));
                        }
                    }
                    None
                })
            };
            if let Some((inv_pkg, cur_method, cur_owner)) = mctx {
                let mro = self.linear_isa(inv_pkg);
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
        let pkg = if let Some(tid) = inv.as_blessable_or_target(&self.heap) {
            match self.heap.blessed(tid) {
                Some(p) => p,
                None => return Err("Can't call method on unblessed reference".to_owned()),
            }
        } else {
            let s = inv.to_perl_string(&self.heap, &self.interner).into_owned();
            self.interner.intern(&s)
        };
        if !super_call && eff_ctx != Context::List && self.method_ic16_epoch == self.isa_epoch {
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
        let lookup_pkg = if super_call { self.frames[fidx].package } else { pkg };
        let found = self.lookup_method(lookup_pkg, method, super_call).or_else(|| {
            if !super_call && self.interner.resolve(lookup_pkg) == "PerlIO::Layer" {
                let _ = crate::stdlib::load_module(self, "PerlIO", false, None, SymId::MAIN);
                self.lookup_method(lookup_pkg, method, false)
            } else {
                None
            }
        });
        let Some((entry, is_autoload, owner_pkg)) = found else {
            return Err(format!(
                "Can't locate object method \"{}\" via package \"{}\"",
                self.interner.resolve(method),
                self.interner.resolve(pkg)
            ));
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
        let inv = self.regs[base + invocant as usize];
        let eff_ctx = self.effective_call_ctx(fidx, ip, dst, ctx);
        let mname = self.regs[base + method_reg as usize]
            .to_perl_string(&self.heap, &self.interner)
            .into_owned();
        let method = self.interner.intern(&mname);
        let pkg = if let Some(tid) = inv.as_blessable_or_target(&self.heap) {
            match self.heap.blessed(tid) {
                Some(p) => p,
                None => return Err("Can't call method on unblessed reference".to_owned()),
            }
        } else {
            let s = inv.to_perl_string(&self.heap, &self.interner).into_owned();
            self.interner.intern(&s)
        };
        let Some((entry, is_autoload, owner_pkg)) = self.lookup_method(pkg, method, false) else {
            return Err(format!(
                "Can't locate object method \"{}\" via package \"{}\"",
                mname,
                self.interner.resolve(pkg)
            ));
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
        let tv = self.regs[base + target_reg as usize];
        let mut entry_opt = self.sub_entry_from_value(tv);
        if entry_opt.is_none() {
            let cur_ip = ip.saturating_sub(1);
            if tv.is_undef() && cur_ip > 0 {
                if let Op::LoadGlobal { dst, sigil: GlobalSigil::Code, pkg, name } = self.subs[fid].ops[cur_ip - 1] {
                    if dst == target_reg {
                        if let Some(cv) = self.find_sub_in_pkg(SymId::MAIN, name) {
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
                let cur_pkg = self.frames[fidx].package;
                let (spkg, ssym) = if let Some(pos) = name_s.rfind("::") {
                    let p = &name_s[..pos];
                    let s = &name_s[pos + 2..];
                    (if p.is_empty() { SymId::MAIN } else { self.interner.intern(p) }, self.interner.intern(s))
                } else {
                    (cur_pkg, self.interner.intern(&name_s))
                };
                if let Some(cv) = self.find_sub_in_pkg(spkg, ssym).or_else(|| self.find_sub_in_pkg(SymId::MAIN, ssym)) {
                    entry_opt = self.sub_entry_from_value(cv);
                }
            }
        }
        let Some(entry) = entry_opt else {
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
                let new_regs = self.subs[new_fid as usize].num_regs as usize;
                self.regs.resize(frame_base + new_regs.max(1), Value::UNDEF);
                let old_upvals = std::mem::replace(&mut self.frames[fidx].upvalues, new_upvals);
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
                let args: Vec<Value> = if let Some(aid) = self.frames[fidx].args_id {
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
        flags_str: u16,
        negated: bool,
        ctx: Context,
    ) -> VmResult<()> {
        let rx = self.resolve_dyn_regex(fid, base, pat_reg, flags_str)?;
        let tv = self.regs[base + target as usize];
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
                None,
            );
            if let Some(info) = info_opt {
                self.apply_match_info(info);
            }
            if matched ^ negated {
                Value::ONE
            } else {
                self.heap.alloc_str_val("")
            }
        };
        self.set_reg_owned(base, dst, res);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_readline_op(&mut self, base: usize, dst: Reg, fh_reg: Reg, ctx: Context) -> VmResult<()> {
        self.ascii_str_cache = None;
        let irs_val = self.heap.cell_get(self.irs_cell);
        let is_default_nl = irs_val == Value::from_small_str("\n").unwrap();
        if fh_reg == u16::MAX && is_default_nl && ctx != Context::List {
            let existing_id = self.regs[base + dst as usize]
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
        if fh_reg == u16::MAX {
            if ctx == Context::List {
                let mut lines = Vec::new();
                while let Some(l) = self.read_argv_record(irs.as_deref()) {
                    lines.push(self.heap.alloc_str(l));
                }
                let n = lines.len() as i64;
                self.list_buf = lines;
                self.set_reg_owned(base, dst, Value::from_i48_unchecked(n));
            } else {
                if irs.as_deref() == Some("\n") && fixed_bytes.is_none() {
                    let existing_id = self.regs[base + dst as usize]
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
                let v = match self.read_argv_record(irs.as_deref()) {
                    Some(l) => self.heap.alloc_str(l),
                    None => Value::UNDEF,
                };
                self.set_reg_owned(base, dst, v);
            }
        } else {
            let fh = self.regs[base + fh_reg as usize];
            if !self.tied_handles.is_empty() {
                let tie_id = self.resolve_io_id(fh).or_else(|| fh.as_ref_target(&self.heap));
                if let Some(&tie_obj) = tie_id.and_then(|id| self.tied_handles.get(&id)) {
                    if ctx == Context::List {
                        let mut lines = Vec::new();
                        loop {
                            let next = match self.call_tied_container_method(tie_obj, SymId::READLINE_METHOD, &[], Context::Scalar) {
                                Some(res) => res?,
                                None => Value::UNDEF,
                            };
                            if !next.is_defined(&self.heap) {
                                self.heap.release(next);
                                break;
                            }
                            lines.push(next);
                        }
                        let n = lines.len() as i64;
                        self.list_buf = lines;
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(n));
                    } else {
                        let v = match self.call_tied_container_method(tie_obj, SymId::READLINE_METHOD, &[], Context::Scalar) {
                            Some(res) => res?,
                            None => Value::UNDEF,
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
                        let next = if let Some(HeapObj::Io(io)) = self.heap.get_mut(io_id) {
                            if let Some(nb) = fixed_bytes {
                                io.read_n_bytes(nb).unwrap_or(None)
                            } else {
                                io.read_record(irs.as_deref()).unwrap_or(None)
                            }
                        } else {
                            None
                        };
                        match next {
                            Some(l) => lines.push(self.heap.alloc_str(l)),
                            None => break,
                        }
                    }
                    let n = lines.len() as i64;
                    self.list_buf = lines;
                    self.set_reg_owned(base, dst, Value::from_i48_unchecked(n));
                } else {
                    let (next, lineno) = if let Some(HeapObj::Io(io)) = self.heap.get_mut(io_id) {
                        let l = if let Some(nb) = fixed_bytes {
                            io.read_n_bytes(nb).unwrap_or(None)
                        } else {
                            io.read_record(irs.as_deref()).unwrap_or(None)
                        };
                        (l, io.lineno)
                    } else {
                        (None, 0)
                    };
                    let lno = Value::from_i64(lineno as i64, &mut self.heap);
                    self.set_global_scalar(SymId::MAIN, SymId::INPUT_LINE_NO, lno);
                    let v = next.map(|l| self.heap.alloc_str(l)).unwrap_or(Value::UNDEF);
                    self.set_reg_owned(base, dst, v);
                }
            } else {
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
        let rx = self.resolve_dyn_regex(fid, base, pat_reg, flags_str)?;
        let tv_in = self.regs[base + target as usize];
        let text = tv_in.to_perl_string(&self.heap, &self.interner).into_owned();
        let repl = self.regs[base + repl_reg as usize].to_perl_string(&self.heap, &self.interner).into_owned();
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
            let rv = if !hit { self.heap.alloc_str_val("") } else { Value::from_i48_unchecked(count as i64) };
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
        let tv_in = self.regs[base + target as usize];
        let text = tv_in.to_perl_string(&self.heap, &self.interner).into_owned();
        let eval_fid = self.subs[fid].sub_protos[eval_sub_idx as usize];
        let descs = self.subs[eval_fid as usize].upvalues.clone();
        let mut upvals = Vec::with_capacity(descs.len());
        for d in descs {
            let uid = if d.is_local {
                let v = self.regs[base + d.index as usize];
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
        let (new_text, count) = self.exec_subst_eval(&rx, &text, eval_fid, &upvals)?;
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
            let rv = if !hit { self.heap.alloc_str_val("") } else { Value::from_i48_unchecked(count as i64) };
            self.set_reg_owned(base, dst, rv);
        }
        Ok(())
    }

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
        let rx = self.resolve_dyn_regex(fid, base, pat_reg, flags_str)?;
        let tv_in = self.regs[base + target as usize];
        let text = tv_in.to_perl_string(&self.heap, &self.interner).into_owned();
        let eval_fid = self.subs[fid].sub_protos[eval_sub_idx as usize];
        let descs = self.subs[eval_fid as usize].upvalues.clone();
        let mut upvals = Vec::with_capacity(descs.len());
        for d in descs {
            let uid = if d.is_local {
                let v = self.regs[base + d.index as usize];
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
        let (new_text, count) = self.exec_subst_eval(&rx, &text, eval_fid, &upvals)?;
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
            let rv = if !hit { self.heap.alloc_str_val("") } else { Value::from_i48_unchecked(count as i64) };
            self.set_reg_owned(base, dst, rv);
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_push_list_flatten_op(&mut self, base: usize, src: Reg, sigil: GlobalSigil) -> VmResult<()> {
        let v = self.regs[base + src as usize];
        let ov_opt = if matches!(sigil, GlobalSigil::Array | GlobalSigil::Hash) {
            self.resolve_overload_container(v, sigil == GlobalSigil::Hash)?
        } else {
            None
        };
        let tgt = ov_opt.unwrap_or(v);
        if let Some(tid) = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap()) {
            match sigil {
                GlobalSigil::Array => {
                    if let Some(&tie_obj) = self.tied_arrays.get(&tid) {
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
                            _ => Vec::new(),
                        };
                        for x in items {
                            self.heap.retain(x);
                            self.list_buf.push(x);
                        }
                    }
                }
                GlobalSigil::Hash => {
                    if let Some(&tie_obj) = self.tied_hashes.get(&tid) {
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
                        if let Some(&pkg) = self.stash_hashes.get(&tid) {
                            self.sync_stash_hash(pkg, tid);
                        }
                        let pairs: Vec<(String, Value)> = match self.heap.get(tid) {
                            Some(HeapObj::Hash(m)) => m.entries_vec(),
                            _ => Vec::new(),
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
    fn exec_index_set_op(&mut self, base: usize, target: Reg, key: Reg, val: Reg, is_hash: bool) -> VmResult<()> {
        let mut tv = self.regs[base + target as usize];
        let kv = self.regs[base + key as usize];
        let vv = self.regs[base + val as usize];
        if kv.is_undef() && !is_hash {
            if tv.is_small_str() || matches!(tv.as_heap().and_then(|id| self.heap.get(id)), Some(HeapObj::Str(_))) {
                let ns = tv.to_perl_string(&self.heap, &self.interner).into_owned();
                let cid = self.resolve_symbolic_scalar_cell(&ns);
                self.heap.cell_set(cid, vv);
                return Ok(());
            }
            if let Some(id) = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap()) {
                if matches!(self.heap.get(id), Some(HeapObj::Glob(_))) {
                    self.assign_glob_to_id(id, vv);
                    return Ok(());
                }
                if matches!(self.heap.get(id), Some(HeapObj::Array(_))) {
                    let new_len = (vv.to_i64(&self.heap) + 1).max(0) as usize;
                    if let Some(&tie_obj) = self.tied_arrays.get(&id) {
                        let lv = Value::from_i64(new_len as i64, &mut self.heap);
                        if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORESIZE, &[lv], Context::Void) {
                            let r = res?;
                            self.heap.release(r);
                        }
                        self.heap.release(lv);
                    } else {
                        let mut removed = Vec::new();
                        if let Some(HeapObj::Array(arr)) = self.heap.get_mut(id) {
                            if new_len > arr.len() {
                                arr.resize(new_len, Value::UNDEF);
                            } else if new_len < arr.len() {
                                removed = arr.split_off(new_len);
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
                if matches!(self.heap.get(id), Some(HeapObj::Regex(_))) {
                    self.heap.retain(vv);
                    if let Some(old) = self.regex_scalars.insert(id, vv) {
                        self.heap.release(old);
                    }
                    return Ok(());
                }
                if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                    self.heap.cell_set(id, vv);
                    return Ok(());
                }
            }
            return Ok(());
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
        let tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        if let Some(id) = tid {
            if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                self.heap.cell_set(id, vv);
            } else if is_hash {
                if let Some(&tie_obj) = self.tied_hashes.get(&id) {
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
                if let Some(&stash_pkg) = self.stash_hashes.get(&id) {
                    self.write_stash_hash_entry(stash_pkg, k_ref, vv);
                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                    return Ok(());
                }
                if id == self.sig_hash_id {
                    self.sync_sig_entry(k_ref, vv);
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
                    self.heap.release(ov);
                }
            } else {
                if let Some(&tie_obj) = self.tied_arrays.get(&id) {
                    if !self.isa_array_ids.is_empty() && self.isa_array_ids.contains(&id) {
                        self.isa_epoch += 1;
                    }
                    let mut idx = kv.to_i64(&self.heap);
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
                            matches!(self.heap.get(eid), Some(HeapObj::LvalueElem { .. }))
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(lv_id) = lv_id_opt {
                    self.write_lvalue_elem(lv_id, vv);
                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                    return Ok(());
                }
                self.heap.retain(vv);
                let old = if let Some(HeapObj::Array(arr)) = self.heap.get_mut(id) {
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
                    self.heap.release(ov);
                }
            }
        } else if kv.is_undef() && !is_hash && !tv.is_undef() {
            let ns = tv.to_perl_string(&self.heap, &self.interner).into_owned();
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
        let mut tv = self.regs[base + target as usize];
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
        let fid = self.frames[self.frames.len() - 1].func_id as usize;
        let vb = self.regs[base + src as usize];
        let mut stack_buf = [0u8; 64];
        let stack_len = if let Some(ib) = vb.as_inline_int() {
            let pbytes = self.subs[fid].const_strs[str_idx as usize].as_bytes();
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
        let tv_in = self.regs[base + target as usize];
        let rv_in = self.regs[base + repl_reg as usize];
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
        let tv_in = self.regs[base + target as usize];
        let f = RegexFlags::from_str(&self.subs[fid].const_strs[flags_str as usize]);
        let replace_empty = self.subs[fid].const_strs[replace_str as usize].is_empty();
        // Fast zero-allocation count-only path (`$s =~ tr/a-z//` or `$s =~ tr/0-9//c`):
        // target string is unchanged, so avoid cloning or allocating a new HeapObj::Str.
        if !non_destructive && replace_empty && !f.translit_del && !f.translit_squash {
            let count = {
                let text = tv_in.to_perl_string(&self.heap, &self.interner);
                let s = &self.subs[fid].const_strs[search_str as usize];
                crate::regex_engine::count_tr_only(&text, s, f)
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
        let s = self.subs[fid].const_strs[search_str as usize].clone();
        let r = self.subs[fid].const_strs[replace_str as usize].clone();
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
            Some(self.regs[base + fh_reg as usize])
        } else {
            None
        };
        let mut args = std::mem::take(&mut self.list_buf);
        if bid == BuiltinId::Select && args.len() != 4 {
            let prev = self.selected_fh;
            if let Some(&fh) = args.first() {
                if let Some(id) = self.resolve_io_id(fh) {
                    self.selected_fh = Some(id);
                }
            }
            for a in args.drain(..) {
                if a.is_heap() {
                    self.heap.release(a);
                }
            }
            if self.list_buf.is_empty() && args.capacity() > self.list_buf.capacity() {
                self.list_buf = args;
            }
            let out = if let Some(prev_id) = prev {
                self.heap.retain_id(prev_id);
                Value::from_heap(prev_id)
            } else {
                self.heap.alloc_str_slice("STDOUT")
            };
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
            let depth = args.first().map(|v| v.to_i64(&self.heap).max(0) as usize).unwrap_or(0);
            for a in args.drain(..) {
                if a.is_heap() {
                    self.heap.release(a);
                }
            }
            if self.list_buf.is_empty() && args.capacity() > self.list_buf.capacity() {
                self.list_buf = args;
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
                    self.list_written = true;
                    self.set_reg_owned(base, dst, Value::from_i48_unchecked(8));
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
            if args.len() == 1 && args[0].as_blessable_or_target(&self.heap).is_some() {
                let obj = args[0];
                self.heap.retain(obj);
                let msg = if !self.overloads.is_empty() && self.is_overloaded(obj) {
                    self.overload_to_perl_string(obj)?
                } else {
                    obj.to_perl_string(&self.heap, &self.interner).into_owned()
                };
                for a in args.drain(..) {
                    if a.is_heap() {
                        self.heap.release(a);
                    }
                }
                if let Some(prev) = self.pending_die_obj.replace(obj) {
                    self.heap.release(prev);
                }
                return Err(msg);
            }
            if args.is_empty() {
                let cur_err = self.get_global_scalar(SymId::MAIN, SymId::EVAL_ERR);
                if cur_err.as_blessable_or_target(&self.heap).is_some() {
                    self.heap.retain(cur_err);
                    let msg = if !self.overloads.is_empty() && self.is_overloaded(cur_err) {
                        self.overload_to_perl_string(cur_err)?
                    } else {
                        cur_err.to_perl_string(&self.heap, &self.interner).into_owned()
                    };
                    if let Some(prev) = self.pending_die_obj.replace(cur_err) {
                        self.heap.release(prev);
                    }
                    return Err(msg);
                }
                let prev = cur_err.to_perl_string(&self.heap, &self.interner);
                if !prev.is_empty() {
                    return Err(format!(
                        "{}\t...propagated at {} line {}.\n",
                        prev,
                        self.current_file(),
                        self.current_line()
                    ));
                }
                return Err(format!(
                    "Died at {} line {}.\n",
                    self.current_file(),
                    self.current_line()
                ));
            }
        }
        if bid == BuiltinId::Warn && self.has_sig_handlers {
            let warn_cb = if let Some(HeapObj::Hash(m)) = self.heap.get(self.sig_hash_id) {
                m.get_str("__WARN__").unwrap_or(Value::UNDEF)
            } else {
                Value::UNDEF
            };
            if warn_cb
                .as_heap()
                .and_then(|id| self.heap.get(id))
                .map(|o| matches!(o, HeapObj::Closure { .. }))
                .unwrap_or(false)
            {
                let mut msg = String::new();
                for a in &args {
                    msg.push_str(&a.to_perl_string(&self.heap, &self.interner));
                }
                if msg.is_empty() {
                    msg.push_str("Warning: something's wrong");
                }
                if !msg.ends_with('\n') {
                    msg.push_str(&format!(" at {} line {}.\n", self.current_file(), self.current_line()));
                }
                for a in args.drain(..) {
                    if a.is_heap() {
                        self.heap.release(a);
                    }
                }
                if self.list_buf.is_empty() && args.capacity() > self.list_buf.capacity() {
                    self.list_buf = args;
                }
                let mv = self.heap.alloc_str(msg);
                self.heap.retain(warn_cb);
                let cr = self.call_value(warn_cb, vec![mv], Context::Void);
                self.heap.release(warn_cb);
                self.heap.release(mv);
                cr?;
                self.set_reg_owned(base, dst, Value::ONE);
                return Ok(());
            }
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
            if let Some(&tie_obj) = aid_opt.and_then(|id| self.tied_arrays.get(&id)) {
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
                    | BuiltinId::Length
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
        if !self.isa_array_ids.is_empty()
            && matches!(
                bid,
                BuiltinId::Push
                    | BuiltinId::Pop
                    | BuiltinId::Shift
                    | BuiltinId::Unshift
                    | BuiltinId::Splice
            )
        {
            if let Some(id) = args
                .first()
                .and_then(|v| v.as_ref_target(&self.heap).or_else(|| v.as_heap()))
            {
                if self.isa_array_ids.contains(&id) {
                    self.isa_epoch += 1;
                }
            }
        }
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
        self.set_reg_owned(base, dst, val);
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
                while i < bytes.len()
                    && matches!(bytes[i], b'-' | b'+' | b' ' | b'#' | b'0'..=b'9' | b'.' | b'*' | b'l' | b'h' | b'j' | b'z' | b't' | b'v')
                {
                    if bytes[i] == b'*' && idx < args.len() {
                        if self.is_overloaded(args[idx]) {
                            let f = self.overload_to_f64(args[idx])?;
                            let nv = self.num_to_value(f);
                            self.heap.release(args[idx]);
                            args[idx] = nv;
                        }
                        idx += 1;
                    }
                    i += 1;
                }
                if i < bytes.len() && idx < args.len() {
                    let spec = bytes[i];
                    if self.is_overloaded(args[idx]) {
                        if matches!(spec, b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'c') {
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
            match self.heap.get(sid) {
                Some(HeapObj::Str(s)) => {
                    let sgen = self.heap.slot_gen(sid);
                    let slen = s.len();
                    let ok = if self.ascii_str_cache == Some((sid, sgen, slen)) {
                        true
                    } else if s.is_ascii() {
                        self.ascii_str_cache = Some((sid, sgen, slen));
                        true
                    } else {
                        false
                    };
                    if ok { Some((Some(sid), s.as_str())) } else { None }
                }
                _ => None,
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

    #[inline(never)]
    fn exec_sort_list(&mut self, base: usize, cmp_reg: Reg, dst: Reg, ctx: Context) -> VmResult<()> {
        let mut items = std::mem::take(&mut self.list_buf);
        if cmp_reg == u16::MAX {
            items.sort_by(|&a, &b| {
                let sa = a.to_perl_string(&self.heap, &self.interner);
                let sb = b.to_perl_string(&self.heap, &self.interner);
                sa.cmp(&sb)
            });
        } else {
            if self.a_cell == GcId(u32::MAX) {
                self.a_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::A);
                self.b_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::B);
            }
            let cb = self.regs[base + cmp_reg as usize];
            let perl_cmp = cb.as_heap().and_then(|cid| match self.heap.get(cid) {
                Some(HeapObj::Closure { func_id, upvalues, .. }) if (*func_id & 0x8000_0000) == 0 => {
                    Some((*func_id, upvalues.clone()))
                }
                _ => None,
            });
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

    #[inline(never)]
    fn exec_qx_op(&mut self, base: usize, dst: Reg, cmd_reg: Reg, ctx: Context) {
        let cmd = self.regs[base + cmd_reg as usize].to_perl_string(&self.heap, &self.interner).into_owned();
        let output = Command::new("sh").arg("-c").arg(&cmd).output();
        match output {
            Ok(o) => {
                let code = (o.status.code().unwrap_or(1) << 8) as i64;
                self.set_global_scalar(SymId::MAIN, SymId::CHILD_ERR, Value::from_i48_unchecked(code));
                let text = String::from_utf8_lossy(&o.stdout).into_owned();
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
    }

    #[cold]
    #[inline(never)]
    fn eval_smartmatch(&mut self, topic: Value, pat: Value) -> VmResult<bool> {
        if pat.is_undef() {
            return Ok(topic.is_undef());
        }
        if let Some(tid) = pat.as_ref_target(&self.heap).or_else(|| pat.as_heap()) {
            match self.heap.get(tid) {
                Some(HeapObj::Array(arr)) => {
                    let elems = arr.clone();
                    for elem in elems {
                        if self.eval_smartmatch(topic, elem)? {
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
            return Ok(false);
        }
        if (!pat.is_heap() && !pat.is_small_str()) && (!topic.is_heap() && !topic.is_small_str()) {
            return Ok(topic.to_f64(&self.heap) == pat.to_f64(&self.heap));
        }
        let ts = topic.to_perl_string(&self.heap, &self.interner);
        let ps = pat.to_perl_string(&self.heap, &self.interner);
        Ok(ts == ps)
    }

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
        let code = self.regs[base + src as usize].to_perl_string(&self.heap, &self.interner).into_owned();
        if is_bytes && code.chars().any(|c| (c as u32) > 0xFF) {
            return Err("Wide character in eval \"string\"\n".to_owned());
        }
        let pkg = self.frames[fidx].package;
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
                    let gid_opt = if d.is_upval {
                        self.frames[fidx].upvalues.get(d.reg_or_upval as usize).copied()
                    } else {
                        self.regs[base + d.reg_or_upval as usize].as_heap()
                    };
                    if let Some(gid) = gid_opt {
                        self.heap.retain_id(gid);
                        env_names.push((sigil, d.name));
                        env_upvals.push(gid);
                    }
                }
            }
        }
        match self.compile_eval_str_with_env(&code, pkg, &env_names) {
            Ok(eval_fid) => {
                let eff_ctx = self.effective_call_ctx(fidx, ip, dst, ctx);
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
                        if e.starts_with("\x00EXIT:") {
                            return Err(e);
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
                for gid in env_upvals {
                    self.heap.release_id(gid);
                }
                let ev = self.heap.alloc_str(format!("{}\n", e));
                self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, ev);
                self.heap.release(ev);
                self.set_reg_owned(base, dst, Value::UNDEF);
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn exec_do_file_op(&mut self, fidx: usize, base: usize, dst: Reg, path_reg: Reg) -> VmResult<()> {
        let p = self.regs[base + path_reg as usize].to_perl_string(&self.heap, &self.interner).into_owned();
        match std::fs::read_to_string(&p) {
            Ok(src) => {
                let v = self.run_source_in_file(&src, &p, self.frames[fidx].package)?;
                self.set_reg_owned(base, dst, v);
            }
            Err(e) => {
                let ev = self.heap.alloc_str(e.to_string());
                self.set_global_scalar(SymId::MAIN, SymId::OS_ERR, ev);
                self.heap.release(ev);
                self.set_reg_owned(base, dst, Value::UNDEF);
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn exec_require_module_op(
        &mut self,
        fidx: usize,
        base: usize,
        dst: Reg,
        spec_reg: Reg,
        is_bareword: bool,
    ) -> VmResult<()> {
        let spec = self.regs[base + spec_reg as usize].to_perl_string(&self.heap, &self.interner).into_owned();
        if !is_bareword && std::path::Path::new(&spec).is_file() {
            let src = std::fs::read_to_string(&spec)
                .map_err(|e| format!("Can't read {}: {}", spec, e))?;
            let v = self.run_source_in_file(&src, &spec, self.frames[fidx].package)?;
            let pv = self.heap.alloc_str(spec.clone());
            self.set_inc(&spec, pv);
            self.heap.release(pv);
            self.set_reg_owned(base, dst, v);
        } else {
            let mod_name = if is_bareword {
                spec
            } else {
                spec.trim_end_matches(".pm").replace('/', "::")
            };
            let pkg = self.frames[fidx].package;
            stdlib::load_module(self, &mod_name, false, None, pkg)?;
            self.set_reg_owned(base, dst, Value::ONE);
        }
        Ok(())
    }

    /// Fast `$/ = "\n"` reader for `<>` writing directly into a caller-reused `String`.
    fn read_argv_line_into(&mut self, dst: &mut String) -> bool {
        loop {
            if let Some(io_id) = self.argv_io {
                let res = if let Some(HeapObj::Io(io)) = self.heap.get_mut(io_id) {
                    let ok = io.read_line_into(dst).unwrap_or(false);
                    let ln = io.lineno;
                    (ok, ln)
                } else {
                    (false, 0)
                };
                if res.0 {
                    self.heap.cell_set(self.lineno_cell, Value::from_i48_unchecked(res.1 as i64));
                    return true;
                }
                if let Some(out_id) = self.current_inplace_out.take() {
                    self.heap.release_id(out_id);
                    self.selected_fh = None;
                }
                self.heap.release_id(io_id);
                self.argv_io = None;
            }
            // Fall back to `read_argv_record` to open the next file / stdin
            if let Some(s) = self.read_argv_record(Some("\n")) {
                *dst = s;
                return true;
            }
            return false;
        }
    }

    /// Read next record from `<>` (reads files listed in `@ARGV`, or `STDIN` if `@ARGV` is empty).
    fn read_argv_record(&mut self, irs: Option<&str>) -> Option<String> {
        loop {
            if let Some(io_id) = self.argv_io {
                let res = if let Some(HeapObj::Io(io)) = self.heap.get_mut(io_id) {
                    let r = io.read_record(irs).unwrap_or(None);
                    let ln = io.lineno;
                    (r, ln)
                } else {
                    (None, 0)
                };
                if let Some(line) = res.0 {
                    let lno = Value::from_i64(res.1 as i64, &mut self.heap);
                    self.set_global_scalar(SymId::MAIN, SymId::INPUT_LINE_NO, lno);
                    return Some(line);
                }
                // Current handle exhausted; close in-place output if active
                if let Some(out_id) = self.current_inplace_out.take() {
                    self.heap.release_id(out_id);
                    self.selected_fh = None;
                }
                self.heap.release_id(io_id);
                self.argv_io = None;
            }

            if self.argv_files.is_empty() && self.argv_idx == 0 {
                // First call: snapshot @ARGV
                let files: Vec<String> = self
                    .get_global_array_opt(SymId::MAIN, SymId::ARGV)
                    .and_then(|aid| match self.heap.get(aid) {
                        Some(HeapObj::Array(a)) => Some(
                            a.iter()
                                .map(|v| v.to_perl_string(&self.heap, &self.interner).into_owned())
                                .collect(),
                        ),
                        _ => None,
                    })
                    .unwrap_or_default();
                if files.is_empty() {
                    self.argv_idx = 1; // mark stdin opened
                    if let Some(stdin_id) = self.get_std_io(SymId::STDIN) {
                        self.heap.retain_id(stdin_id);
                        self.argv_io = Some(stdin_id);
                        continue;
                    }
                    return None;
                }
                self.argv_files = files;
            }

            if self.argv_idx >= self.argv_files.len() {
                return None;
            }
            let path = self.argv_files[self.argv_idx].clone();
            self.argv_idx += 1;
            let pv = self.heap.alloc_str(path.clone());
            self.set_global_scalar(SymId::MAIN, SymId::ARGV, pv);
            self.heap.release(pv);

            if path == "-" {
                if let Some(stdin_id) = self.get_std_io(SymId::STDIN) {
                    self.heap.retain_id(stdin_id);
                    self.argv_io = Some(stdin_id);
                    continue;
                }
            }

            // Support `-i[ext]` in-place editing
            if let Some(ext) = self.inplace_ext.clone() {
                let bak_path = if ext.is_empty() {
                    format!("{}.perlrs.tmpbak", path)
                } else {
                    format!("{}{}", path, ext)
                };
                if std::fs::rename(&path, &bak_path).is_ok() {
                    if let (Ok(in_f), Ok(out_f)) = (std::fs::File::open(&bak_path), std::fs::File::create(&path)) {
                        if ext.is_empty() {
                            let _ = std::fs::remove_file(&bak_path);
                        }
                        let in_id = self.heap.alloc(HeapObj::Io(Box::new(IoObj::from_file(in_f, path.clone(), "<".to_owned()))));
                        let out_id = self.heap.alloc(HeapObj::Io(Box::new(IoObj::from_file(out_f, path, ">".to_owned()))));
                        self.argv_io = Some(in_id);
                        self.current_inplace_out = Some(out_id);
                        self.selected_fh = Some(out_id);
                        continue;
                    }
                }
            }

            match std::fs::File::open(&path) {
                Ok(f) => {
                    let io_id = self.heap.alloc(HeapObj::Io(Box::new(IoObj::from_file(f, path, "<".to_owned()))));
                    self.argv_io = Some(io_id);
                }
                Err(e) => {
                    let msg = format!("Can't open {}: {}\n", path, e);
                    let _ = self.write_stderr(msg.as_bytes());
                }
            }
        }
    }

    #[cold]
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
                if s.len() <= 512 {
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
    fn exec_build_range_list_op(&mut self, base: usize, lhs: Reg, rhs: Reg) {
        let a = self.regs[base + lhs as usize];
        let b = self.regs[base + rhs as usize];
        if let (Some(ia), Some(ib)) = (a.as_exact_int(&self.heap), b.as_exact_int(&self.heap)) {
            if ia <= ib {
                for n in ia..=ib {
                    self.list_buf.push(Value::from_i64(n, &mut self.heap));
                }
            }
        } else {
            let sa = a.to_perl_string(&self.heap, &self.interner).into_owned();
            let sb = b.to_perl_string(&self.heap, &self.interner).into_owned();
            if !sa.is_empty() && sa.bytes().all(|c| c.is_ascii_alphanumeric()) && !sb.is_empty() {
                let mut cur = sa;
                let mut guard = 0usize;
                while cur.len() <= sb.len() && guard < 100_000 {
                    let sv = self.heap.alloc_str(cur.clone());
                    self.list_buf.push(sv);
                    if cur == sb {
                        break;
                    }
                    match perl_str_inc(&cur) {
                        Some(next) if next.len() <= sb.len() => cur = next,
                        _ => break,
                    }
                    guard += 1;
                }
            } else {
                let ia = a.to_i64(&self.heap);
                let ib = b.to_i64(&self.heap);
                if ia <= ib {
                    for n in ia..=ib {
                        self.list_buf.push(Value::from_i64(n, &mut self.heap));
                    }
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn exec_repeat_list_op(&mut self, base: usize, dst: Reg, count_reg: Reg, ctx: Context) -> VmResult<()> {
        let items = std::mem::take(&mut self.list_buf);
        let raw_n = self.regs[base + count_reg as usize].to_i64(&self.heap);
        if raw_n < 0 {
            let fidx = self.frames.len() - 1;
            let warn_on = (self.frames[fidx].warnings_mask & warn_flags::MISC) != 0
                || self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
            if warn_on {
                let msg = format!(
                    "Negative repeat count does nothing at {} line {}.\n",
                    self.current_file(),
                    self.current_line()
                );
                self.emit_runtime_warning(msg)?;
            }
        }
        let n = raw_n.max(0) as usize;
        if ctx == Context::List {
            if n > 0 && !items.is_empty() {
                self.list_buf.reserve(items.len() * n);
                for _ in 0..n {
                    for &it in &items {
                        self.heap.retain(it);
                        self.list_buf.push(it);
                    }
                }
            }
            let len = self.list_buf.len() as i64;
            for it in items {
                self.heap.release(it);
            }
            self.set_reg_owned(base, dst, Value::from_i48_unchecked(len));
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
    fn exec_glob_op(&mut self, fid: usize, base: usize, dst: Reg, pat_str: u16, ctx: Context) -> VmResult<()> {
        let pat = self.subs[fid].const_strs[pat_str as usize].clone();
        let pv = self.heap.alloc_str(pat);
        let res = builtins::call_builtin(self, BuiltinId::Glob, vec![pv], None, ctx)?;
        self.heap.release(pv);
        self.set_reg_owned(base, dst, res);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_file_test_op(&mut self, base: usize, dst: Reg, flag: char, operand: Reg) {
        let op_v = self.regs[base + operand as usize];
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
    fn exec_hash_get_const_op(&mut self, fid: usize, base: usize, dst: Reg, target: Reg, key_idx: u16) -> VmResult<()> {
        let mut tv = self.regs[base + target as usize];
        if tv.is_undef() {
            let rv = self.heap.alloc_hash_ref(PerlHash::new());
            self.set_reg_owned(base, target, rv);
            tv = rv;
        }
        if let Some(id) = tv.as_heap() {
            if matches!(self.heap.get(id), Some(HeapObj::Glob(_))) {
                let k = self.subs[fid].const_strs[key_idx as usize].clone();
                let rv = self.read_glob_slot(id, &k);
                self.set_reg_owned(base, dst, rv);
                return Ok(());
            }
        }
        let ov_opt = self.resolve_overload_container(tv, true)?;
        let tgt = ov_opt.unwrap_or(tv);
        let tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        if let Some(id) = tid {
            if let Some(&tie_obj) = self.tied_hashes.get(&id) {
                let kv = self.subs[fid].const_str_vals[key_idx as usize];
                let out = match self.call_tied_container_method(tie_obj, SymId::FETCH, &[kv], Context::Scalar) {
                    Some(res) => res?,
                    None => Value::UNDEF,
                };
                if let Some(ov) = ov_opt { self.heap.release(ov); }
                self.set_reg_owned(base, dst, out);
                return Ok(());
            }
            if let Some(&pkg) = self.stash_hashes.get(&id) {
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
                let ks = self.subs[fid].const_strs[key_idx as usize].clone();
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
        let mut tv = self.regs[base + target as usize];
        let vv = self.regs[base + val as usize];
        if tv.is_undef() {
            let v = self.heap.take_scratch_vec();
            let rv = self.heap.alloc_array_ref(v);
            self.set_reg_owned(base, target, rv);
            tv = rv;
        }
        let ov_opt = self.resolve_overload_container(tv, false)?;
        let tgt = ov_opt.unwrap_or(tv);
        let tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        if let Some(id) = tid {
            if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                self.heap.cell_set(id, vv);
            } else if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
                        matches!(self.heap.get(eid), Some(HeapObj::LvalueElem { .. }))
                    })
                } else {
                    None
                };
                if let Some(lv_id) = lv_id_opt {
                    self.write_lvalue_elem(lv_id, vv);
                    if let Some(ov) = ov_opt { self.heap.release(ov); }
                    return Ok(());
                }
                self.heap.retain(vv);
                let old = if let Some(HeapObj::Array(arr)) = self.heap.get_mut(id) {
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
                };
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
                    self.heap.release(ov);
                }
            }
        }
        if let Some(ov) = ov_opt { self.heap.release(ov); }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn exec_hash_set_const_op(&mut self, base: usize, target: Reg, key_idx: u16, val: Reg) -> VmResult<()> {
        let fid = self.frames[self.frames.len() - 1].func_id as usize;
        let kv = self.subs[fid].const_str_vals[key_idx as usize];
        let mut tv = self.regs[base + target as usize];
        let vv = self.regs[base + val as usize];
        if tv.is_undef() {
            let rv = self.heap.alloc_hash_ref(PerlHash::new());
            self.set_reg_owned(base, target, rv);
            tv = rv;
        }
        let ov_opt = self.resolve_overload_container(tv, true)?;
        let tgt = ov_opt.unwrap_or(tv);
        let tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        if let Some(id) = tid {
            if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                self.heap.cell_set(id, vv);
            } else if let Some(&tie_obj) = self.tied_hashes.get(&id) {
                if let Some(res) = self.call_tied_container_method(tie_obj, SymId::STORE, &[kv, vv], Context::Void) {
                    let r = res?;
                    self.heap.release(r);
                }
            } else if let Some(&stash_pkg) = self.stash_hashes.get(&id) {
                let k_owned = self.subs[fid].const_strs[key_idx as usize].clone();
                self.write_stash_hash_entry(stash_pkg, &k_owned, vv);
            } else {
                if id == self.sig_hash_id {
                    let ks = self.subs[fid].const_strs[key_idx as usize].clone();
                    self.sync_sig_entry(&ks, vv);
                }
                if !self.pos_map.is_empty() {
                    let hk = Self::pos_hash_key(self.subs[fid].const_strs[key_idx as usize].as_str());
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
                    let k_owned = self.subs[fid].const_strs[key_idx as usize].clone();
                    if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                        m.insert(k_owned, vv)
                    } else {
                        self.heap.release(vv);
                        None
                    }
                };
                if let Some(ov) = old {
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
    ) {
        let mut tv = self.regs[base + target as usize];
        if tv.is_undef() {
            let rv = self.heap.alloc_hash_ref(PerlHash::new());
            self.set_reg_owned(base, target, rv);
            tv = rv;
        }
        let kv = self.regs[base + key as usize];
        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
        let Some(id) = tid else {
            if want_val {
                self.set_reg_owned(base, dst, Value::from_i48_unchecked(delta as i64));
            }
            return;
        };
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
            return;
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
    }

    #[cold]
    #[inline(never)]
    fn exec_index_exists_op(&mut self, base: usize, dst: Reg, target: Reg, key: Reg, is_hash: bool) -> VmResult<()> {
        let tv = self.regs[base + target as usize];
        let kv = self.regs[base + key as usize];
        let ov_opt = self.resolve_overload_container(tv, is_hash)?;
        let tgt = ov_opt.unwrap_or(tv);
        let tid = tgt.as_ref_target(&self.heap).or_else(|| tgt.as_heap());
        let exists = if let Some(id) = tid {
            if is_hash {
                if let Some(&tie_obj) = self.tied_hashes.get(&id) {
                    let rv = match self.call_tied_container_method(tie_obj, SymId::EXISTS_METHOD, &[kv], Context::Scalar) {
                        Some(res) => res?,
                        None => Value::FALSE,
                    };
                    let b = rv.is_truthy(&self.heap);
                    self.heap.release(rv);
                    b
                } else {
                    if let Some(&pkg) = self.stash_hashes.get(&id) {
                        self.sync_stash_hash(pkg, id);
                    }
                    if kv.is_small_str() {
                        matches!(self.heap.get(id), Some(HeapObj::Hash(m)) if m.get_by_val(kv, "").is_some())
                    } else {
                        let k = kv.to_perl_string(&self.heap, &self.interner);
                        matches!(self.heap.get(id), Some(HeapObj::Hash(m)) if m.contains_key(&k))
                    }
                }
            } else if let Some(&tie_obj) = self.tied_arrays.get(&id) {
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
        let mut tv = self.regs[base + target as usize];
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
        let fid = self.frames[self.frames.len() - 1].func_id as usize;
        let sa = self.regs[base + a as usize].to_perl_string(&self.heap, &self.interner);
        let sb = self.regs[base + b as usize].to_perl_string(&self.heap, &self.interner);
        let sep = if sep_idx == u16::MAX {
            ""
        } else {
            self.subs[fid].const_strs[sep_idx as usize].as_str()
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
    if !repl.contains('$') && !repl.contains('\\') {
        return repl.to_owned();
    }
    let bytes = repl.as_bytes();
    let mut out = String::with_capacity(repl.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 1;
            match bytes[i] {
                b'n' => out.push('\n'),
                b't' => out.push('\t'),
                b'r' => out.push('\r'),
                other => out.push(other as char),
            }
            i += 1;
            continue;
        }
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
            None => return Ok(vm.heap.alloc_str_val("")),
        }
    } else {
        let s = inv.to_perl_string(&vm.heap, &vm.interner).into_owned();
        vm.interner.intern(&s)
    };
    let mro = vm.linear_isa(pkg);
    let hit = mro.iter().any(|&p| vm.interner.resolve(p) == target_name);
    Ok(if hit { Value::ONE } else { vm.heap.alloc_str_val("") })
}

fn universal_can(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let inv = args[0];
    let method_name = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
    let msym = vm.interner.intern(&method_name);
    let pkg = if let Some(tid) = inv.as_blessable_or_target(&vm.heap) {
        match vm.heap.blessed(tid) {
            Some(p) => p,
            None => return Ok(Value::UNDEF),
        }
    } else {
        let s = inv.to_perl_string(&vm.heap, &vm.interner).into_owned();
        vm.interner.intern(&s)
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

struct MatchInfo {
    amp_vars: Option<(String, String, String)>,
    named: Vec<(String, Option<String>)>,
    offsets: Option<(Vec<Option<i64>>, Vec<Option<i64>>)>,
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
    fn as_slice(&self) -> &[ReplPart<'a>] {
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
fn set_capture_in_place(last_captures: &mut CaptureBuf, idx: usize, slice: Option<&str>) {
    last_captures.set(idx, slice);
}

#[inline(never)]
fn try_fast_substr_void_4arg(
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
fn try_fast_substr_3arg_fast(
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
    let mut sbuf = [0u8; 8];
    let s_bytes: &[u8] = if let Some((b, l)) = inner.as_small_str() {
        if !b[..l].is_ascii() {
            return None;
        }
        sbuf[..l].copy_from_slice(&b[..l]);
        &sbuf[..l]
    } else if let Some(sid) = inner.as_heap() {
        let sgen = heap.slot_gen(sid);
        let Some(HeapObj::Str(s)) = heap.get(sid) else {
            return None;
        };
        let slen = s.len();
        if *ascii_str_cache != Some((sid, sgen, slen)) {
            if !s.is_ascii() {
                return None;
            }
            *ascii_str_cache = Some((sid, sgen, slen));
        }
        s.as_bytes()
    } else {
        return None;
    };
    let slen = s_bytes.len();
    let total = slen as i64;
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
    let slice_len = end - start;
    let out = if slice_len <= 6 {
        unsafe { Value::from_small_bytes_unchecked(&s_bytes[start..end]) }
    } else {
        let owned = unsafe { std::str::from_utf8_unchecked(&s_bytes[start..end]) }.to_owned();
        heap.alloc_str(owned)
    };
    for a in list_buf.drain(..) {
        if a.is_heap() {
            heap.release(a);
        }
    }
    Some(out)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn exec_match_bytes_global_fast(
    re: &regex::bytes::Regex,
    regs: &[Value],
    base: usize,
    target: Reg,
    prev_op: Option<Op>,
    upvalues: &[GcId],
    scalar_ic4: &[(SymId, SymId, GcId); 4],
    heap: &Heap,
    pos_map: &mut PosTable,
    last_match_pos: &mut usize,
    last_captures: &mut CaptureBuf,
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
) -> Option<bool> {
    let tv = regs[target as usize];
    let mut sstr_buf = [0u8; 8];
    let sb: &[u8] = if let Some((b, l)) = tv.as_small_str() {
        sstr_buf[..l].copy_from_slice(&b[..l]);
        if !sstr_buf[..l].is_ascii() {
            return None;
        }
        &sstr_buf[..l]
    } else if let Some(id) = tv.as_heap() {
        let Some(HeapObj::Str(s)) = heap.get(id) else {
            return None;
        };
        let sgen = heap.slot_gen(id);
        let slen = s.len();
        if *ascii_str_cache != Some((id, sgen, slen)) {
            if !s.is_ascii() {
                return None;
            }
            *ascii_str_cache = Some((id, sgen, slen));
        }
        s.as_bytes()
    } else {
        return None;
    };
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
        ((heap.slot_gen(id) as u64) << 32) ^ (id.0 as u64) ^ ((sb.len() as u64) << 48)
    } else {
        tv.0
    };
    let start = match pos_map.get_copied(&pkey) {
        Some((p, saved_sig)) if saved_sig == sig => p.min(sb.len()),
        _ => 0,
    };
    let matched = if let Some(m) = re.find_at(sb, start) {
        let e = m.end();
        pos_map.insert(pkey, (e, sig));
        *last_match_pos = e;
        last_captures.clear();
        true
    } else {
        pos_map.remove(&pkey);
        *last_match_pos = 0;
        false
    };
    Some(matched)
}

#[inline(never)]
fn exec_match_scalar_borrowed(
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
    let start = if rx.flags.global {
        if let Some((k, sig)) = pos_info {
            match pos_map.get_copied(&k) {
                Some((p, saved_sig)) if saved_sig == sig => p.min(text.len()),
                _ => 0,
            }
        } else {
            (*last_match_pos).min(text.len())
        }
    } else {
        0
    };

    let mut matched_span: Option<(usize, usize)> = None;
    let mut named_out: Vec<(String, Option<String>)> = Vec::new();
    let mut handled = false;

    let mut cap_spans_out: Vec<Option<(usize, usize)>> = Vec::new();
    if !uses_match_vars {
        match &rx.backend {
        crate::regex_engine::RegexBackend::AnchoredToken(spec)
            if matches!(
                spec.kind,
                crate::regex_engine::AnchoredTokenKind::SkipWs
                    | crate::regex_engine::AnchoredTokenKind::Literal { capture: false, .. }
                    | crate::regex_engine::AnchoredTokenKind::JsonStrChunk
                    | crate::regex_engine::AnchoredTokenKind::NumberDec { .. }
                    | crate::regex_engine::AnchoredTokenKind::MultiBranchLexer { .. }
            ) =>
        {
            handled = true;
            let hay = text.as_bytes();
            let mut pos = start;
            if spec.skip_ws {
                while pos < hay.len() {
                    let b = hay[pos];
                    if b < 0x80 {
                        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c') {
                            pos += 1;
                        } else {
                            break;
                        }
                    } else {
                        handled = false;
                        break;
                    }
                }
            }
            if handled {
                match &spec.kind {
                    crate::regex_engine::AnchoredTokenKind::SkipWs => {
                        last_captures.clear();
                        matched_span = Some((start, pos));
                    }
                    crate::regex_engine::AnchoredTokenKind::Literal {
                        lit,
                        trailing_ws,
                        trailing_wb,
                        ..
                    } => {
                        if hay[pos..].starts_with(lit) {
                            let mut end = pos + lit.len();
                            let mut ok = true;
                            if *trailing_wb && end < hay.len() {
                                let nb = hay[end];
                                if nb < 0x80 {
                                    if nb.is_ascii_alphanumeric() || nb == b'_' {
                                        ok = false;
                                    }
                                } else {
                                    handled = false;
                                    ok = false;
                                }
                            }
                            if ok && *trailing_ws {
                                while end < hay.len() {
                                    let b = hay[end];
                                    if b < 0x80 {
                                        if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c') {
                                            end += 1;
                                        } else {
                                            break;
                                        }
                                    } else {
                                        handled = false;
                                        ok = false;
                                        break;
                                    }
                                }
                            }
                            if ok {
                                last_captures.clear();
                                matched_span = Some((start, end));
                            }
                        }
                    }
                    crate::regex_engine::AnchoredTokenKind::JsonStrChunk => {
                        if pos < hay.len() {
                            let b = hay[pos];
                            if b == b'\\' {
                                if pos + 1 < hay.len()
                                    && matches!(hay[pos + 1], b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't')
                                {
                                    last_captures.set_len(2);
                                    set_capture_in_place(last_captures, 0, None);
                                    set_capture_in_place(last_captures, 1, Some(&text[pos + 1..pos + 2]));
                                    matched_span = Some((start, pos + 2));
                                }
                            } else if b != b'"' {
                                let end = match memchr::memchr2(b'"', b'\\', &hay[pos..]) {
                                    Some(off) => pos + off,
                                    None => hay.len(),
                                };
                                last_captures.set_len(2);
                                set_capture_in_place(last_captures, 0, Some(&text[pos..end]));
                                set_capture_in_place(last_captures, 1, None);
                                matched_span = Some((start, end));
                            }
                        }
                    }
                    crate::regex_engine::AnchoredTokenKind::NumberDec { capture, signed } => {
                        let num_start = pos;
                        let mut p = pos;
                        if *signed && p < hay.len() && hay[p] == b'-' {
                            p += 1;
                        }
                        if p < hay.len() {
                            if hay[p] >= 0x80 {
                                handled = false;
                            } else if hay[p].is_ascii_digit() {
                                let mut end = p + 1;
                                while end < hay.len() && hay[end].is_ascii_digit() {
                                    end += 1;
                                }
                                if end < hay.len() && hay[end] >= 0x80 {
                                    handled = false;
                                } else {
                                    if end + 1 < hay.len() && hay[end] == b'.' {
                                        if hay[end + 1] >= 0x80 {
                                            handled = false;
                                        } else if hay[end + 1].is_ascii_digit() {
                                            end += 2;
                                            while end < hay.len() && hay[end].is_ascii_digit() {
                                                end += 1;
                                            }
                                            if end < hay.len() && hay[end] >= 0x80 {
                                                handled = false;
                                            }
                                        }
                                    }
                                    if handled {
                                        if *capture {
                                            last_captures.set_len(1);
                                            set_capture_in_place(last_captures, 0, Some(&text[num_start..end]));
                                        } else {
                                            last_captures.clear();
                                        }
                                        matched_span = Some((start, end));
                                    }
                                }
                            }
                        }
                    }
                    crate::regex_engine::AnchoredTokenKind::MultiBranchLexer {
                        branches,
                        num_caps,
                        dispatch,
                        ..
                    } => {
                        match crate::regex_engine::match_multi_branch_lexer(
                            hay, pos, branches, dispatch,
                        ) {
                            Ok(Some((end, cap_opt))) => {
                                let nc = *num_caps;
                                last_captures.set_len(nc);
                                let win = cap_opt.map(|(ci, _, _)| ci);
                                for i in 0..nc {
                                    if win == Some(i) {
                                        let (_, cs, ce) = cap_opt.unwrap();
                                        set_capture_in_place(
                                            last_captures,
                                            i,
                                            Some(&text[cs..ce]),
                                        );
                                    } else {
                                        set_capture_in_place(last_captures, i, None);
                                    }
                                }
                                matched_span = Some((start, end));
                            }
                            Ok(None) => {}
                            Err(()) => {
                                handled = false;
                            }
                        }
                    }
                    _ => unreachable!(),
                }
            }
        }
        crate::regex_engine::RegexBackend::Fancy { re, unicode_norm, .. }
            if unicode_norm.is_none() || known_ascii.unwrap_or_else(|| text.is_ascii()) =>
        {
            handled = true;
            if let Ok(Some(caps)) = re.captures_from_pos(text, start) {
                if let Some(m0) = caps.get(0) {
                    let nc = caps.len().saturating_sub(1);
                    if nc == 0 {
                        last_captures.clear();
                    } else {
                        last_captures.set_len(nc);
                        for i in 0..nc {
                            set_capture_in_place(
                                last_captures,
                                i,
                                caps.get(i + 1).map(|cm| &text[cm.start()..cm.end()]),
                            );
                        }
                    }
                    for (idx, name_opt) in rx.capture_names.iter().enumerate() {
                        if let Some(ref name) = name_opt {
                            named_out.push((
                                name.clone(),
                                caps.get(idx + 1).map(|cm| text[cm.start()..cm.end()].to_owned()),
                            ));
                        }
                    }
                    matched_span = Some((m0.start(), m0.end()));
                }
            }
        }
        crate::regex_engine::RegexBackend::ExactLiteral(lit) => {
            handled = true;
            if start == 0 {
                let hay = text.as_bytes();
                if hay == lit.as_ref()
                    || (hay.len() == lit.len() + 1
                        && hay[lit.len()] == b'\n'
                        && &hay[..lit.len()] == lit.as_ref())
                {
                    last_captures.clear();
                    matched_span = Some((0, lit.len()));
                }
            }
        }
        crate::regex_engine::RegexBackend::AnchoredGBytes { re, first_bytes, has_end_anchor, locs, .. }
            if known_ascii.unwrap_or_else(|| text.is_ascii()) =>
        {
            handled = true;
            let slice = &text.as_bytes()[start..];
            let skip = if let Some(fb) = first_bytes {
                match slice.first() {
                    Some(&b0) => (fb[(b0 as usize) >> 6] & (1u64 << (b0 & 63))) == 0,
                    None => true,
                }
            } else {
                false
            };
            if !skip {
                let ncaps = re.captures_len();
                if ncaps == 1 && rx.capture_names.is_empty() {
                    if let Some(m) = re.find(slice) {
                        last_captures.clear();
                        matched_span = Some((start + m.start(), start + m.end()));
                    }
                } else {
                    let mut locs_ref = locs.borrow_mut();
                    let loc = locs_ref.get_or_insert_with(|| re.capture_locations());
                    let m_opt = if !*has_end_anchor && slice.len() > 256 {
                        if let Some(mf) = re.find(slice) {
                            let cap_end = (mf.end() + 1).min(slice.len());
                            re.captures_read(loc, &slice[..cap_end])
                        } else {
                            None
                        }
                    } else {
                        re.captures_read(loc, slice)
                    };
                    if let Some(m) = m_opt {
                        let nc = ncaps.saturating_sub(1);
                        last_captures.set_len(nc);
                        for i in 0..nc {
                            set_capture_in_place(
                                last_captures,
                                i,
                                loc.get(i + 1).map(|(cs, ce)| &text[start + cs..start + ce]),
                            );
                        }
                        for (idx, name_opt) in rx.capture_names.iter().enumerate() {
                            if let Some(ref name) = name_opt {
                                named_out.push((
                                    name.clone(),
                                    loc.get(idx + 1)
                                        .map(|(cs, ce)| text[start + cs..start + ce].to_owned()),
                                ));
                            }
                        }
                        matched_span = Some((start + m.start(), start + m.end()));
                    }
                }
            }
        }
        crate::regex_engine::RegexBackend::BytesFast { re, .. }
            if known_ascii.unwrap_or_else(|| text.is_ascii()) =>
        {
            handled = true;
            let bytes = text.as_bytes();
            let ncaps = re.captures_len();
            if ncaps == 1 && rx.capture_names.is_empty() {
                if let Some(m) = re.find_at(bytes, start) {
                    last_captures.clear();
                    matched_span = Some((m.start(), m.end()));
                }
            } else {
                let re_ptr = re as *const regex::bytes::Regex as usize;
                let locs = match bytes_capture_locs {
                    Some((p, l)) if *p == re_ptr => l,
                    slot => {
                        *slot = Some((re_ptr, re.capture_locations()));
                        &mut slot.as_mut().unwrap().1
                    }
                };
                if let Some(m) = re.captures_read_at(locs, bytes, start) {
                    let nc = ncaps.saturating_sub(1);
                    last_captures.set_len(nc);
                    for i in 0..nc {
                        set_capture_in_place(
                            last_captures,
                            i,
                            locs.get(i + 1).map(|(cs, ce)| &text[cs..ce]),
                        );
                    }
                    for (idx, name_opt) in rx.capture_names.iter().enumerate() {
                        if let Some(ref name) = name_opt {
                            named_out.push((
                                name.clone(),
                                locs.get(idx + 1).map(|(cs, ce)| text[cs..ce].to_owned()),
                            ));
                        }
                    }
                    matched_span = Some((m.start(), m.end()));
                }
            }
        }
        crate::regex_engine::RegexBackend::Fast(re) => {
            handled = true;
            let ncaps = re.captures_len();
            if ncaps == 1 && rx.capture_names.is_empty() {
                if let Some(m) = re.find_at(text, start) {
                    last_captures.clear();
                    matched_span = Some((m.start(), m.end()));
                }
            } else {
                let mut locs_ref = rx.capture_locs.borrow_mut();
                let locs = locs_ref.get_or_insert_with(|| re.capture_locations());
                if let Some(m) = re.captures_read_at(locs, text, start) {
                    let nc = ncaps.saturating_sub(1);
                    last_captures.set_len(nc);
                    for i in 0..nc {
                        set_capture_in_place(
                            last_captures,
                            i,
                            locs.get(i + 1).map(|(cs, ce)| &text[cs..ce]),
                        );
                    }
                    for (idx, name_opt) in rx.capture_names.iter().enumerate() {
                        if let Some(ref name) = name_opt {
                            named_out.push((
                                name.clone(),
                                locs.get(idx + 1).map(|(cs, ce)| text[cs..ce].to_owned()),
                            ));
                        }
                    }
                    matched_span = Some((m.start(), m.end()));
                }
            }
        }
        _ => {}
        }
    }

    if !handled {
        if let Some(m) = rx.find_from(text, start) {
            let nc = m.captures.len();
            last_captures.set_len(nc);
            for (i, c) in m.captures.iter().enumerate() {
                set_capture_in_place(last_captures, i, c.map(|(cs, ce)| &text[cs..ce]));
            }
            if uses_match_vars {
                cap_spans_out = m.captures;
            }
            named_out = m.named;
            matched_span = Some(m.full_span);
        }
    }

    if let Some((s, e)) = matched_span {
        if rx.flags.global {
            if let Some((k, sig)) = pos_info {
                pos_map.insert(k, (e, sig));
            }
            *last_match_pos = e;
        } else if !rx.flags.keep_pos {
            if let Some((k, _)) = pos_info {
                pos_map.remove(&k);
            }
        }
        let info = if uses_match_vars || !named_out.is_empty() {
            let amp_vars = if uses_match_vars {
                Some((text[..s].to_owned(), text[s..e].to_owned(), text[e..].to_owned()))
            } else {
                None
            };
            let offsets = if uses_match_vars {
                Some(spans_to_char_offsets(text, (s, e), &cap_spans_out))
            } else {
                None
            };
            Some(MatchInfo { amp_vars, named: named_out, offsets })
        } else {
            None
        };
        (true, info)
    } else {
        if rx.flags.global && !rx.flags.keep_pos {
            if let Some((k, _)) = pos_info {
                pos_map.remove(&k);
            }
            *last_match_pos = 0;
        }
        (false, None)
    }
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
    let parsed = parse_subst_repl(repl);
    let parts = parsed.as_slice();
    let mut pos = 0usize;
    let mut count = 0usize;
    let mut cur = first;
    if let [ReplPart::Group(g1 @ 1..=2), ReplPart::Lit(lit), ReplPart::Group(g2 @ 1..=2)] = *parts {
        let lit_b = lit.as_bytes();
        let lit_len = lit_b.len();
        if sep_empty && lit_len == 1 && g1 != g2 {
            let mut out = Vec::<u8>::with_capacity(text.len() + (text.len() >> 1));
            let sep_ch = lit_b[0];
            if g1 == 2 {
                loop {
                    let ((s, e), c1, c2) = cur;
                    let s1 = &bytes[c2.0..c2.1];
                    let s2 = &bytes[c1.0..c1.1];
                    let p_len = s - pos;
                    let need = p_len + s1.len() + 1 + s2.len();
                    let cur_len = out.len();
                    unsafe {
                        let mut dst = out.as_mut_ptr().add(cur_len);
                        std::ptr::copy_nonoverlapping(bytes.as_ptr().add(pos), dst, p_len);
                        dst = dst.add(p_len);
                        std::ptr::copy_nonoverlapping(s1.as_ptr(), dst, s1.len());
                        dst = dst.add(s1.len());
                        *dst = sep_ch;
                        dst = dst.add(1);
                        std::ptr::copy_nonoverlapping(s2.as_ptr(), dst, s2.len());
                        out.set_len(cur_len + need);
                    }
                    count += 1;
                    pos = e;
                    if !global {
                        break;
                    }
                    let Some(nxt) = match_two_class_adjacent(bytes, pos, class1, class2) else {
                        break;
                    };
                    cur = nxt;
                }
            } else {
                loop {
                    let ((s, e), c1, c2) = cur;
                    let s1 = &bytes[c1.0..c1.1];
                    let s2 = &bytes[c2.0..c2.1];
                    let p_len = s - pos;
                    let need = p_len + s1.len() + 1 + s2.len();
                    let cur_len = out.len();
                    unsafe {
                        let mut dst = out.as_mut_ptr().add(cur_len);
                        std::ptr::copy_nonoverlapping(bytes.as_ptr().add(pos), dst, p_len);
                        dst = dst.add(p_len);
                        std::ptr::copy_nonoverlapping(s1.as_ptr(), dst, s1.len());
                        dst = dst.add(s1.len());
                        *dst = sep_ch;
                        dst = dst.add(1);
                        std::ptr::copy_nonoverlapping(s2.as_ptr(), dst, s2.len());
                        out.set_len(cur_len + need);
                    }
                    count += 1;
                    pos = e;
                    if !global {
                        break;
                    }
                    let Some(nxt) = match_two_class_adjacent(bytes, pos, class1, class2) else {
                        break;
                    };
                    cur = nxt;
                }
            }
            if pos < text.len() {
                out.extend_from_slice(&bytes[pos..]);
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
                })
            } else {
                None
            };
            return (Some(buf), count, info);
        }
    }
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
        })
    } else {
        None
    };
    (Some(buf), count, info)
}

fn exec_subst_pure(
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
                        Some(MatchInfo { amp_vars, named, offsets: None })
                    } else {
                        None
                    }
                } else {
                    None
                };
                return (out, count, info);
            }
        }
        if let crate::regex_engine::RegexBackend::Fast(re) = &rx.backend {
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
                    Some(MatchInfo { amp_vars, named, offsets: None })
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
    if let crate::regex_engine::RegexBackend::Fast(re) = &rx.backend {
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
                Some(MatchInfo { amp_vars, named, offsets: None })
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
                    Some(MatchInfo { amp_vars, named, offsets: None })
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
            Some(MatchInfo { amp_vars, named: m.named, offsets })
        } else {
            None
        }
    });
    (out, count, info)
}

#[inline(always)]
fn fast_as_f64(v: Value) -> Option<f64> {
    if let Some(f) = v.as_float() {
        Some(f)
    } else if let Some(i) = v.as_inline_int() {
        Some(i as f64)
    } else {
        None
    }
}

#[inline(always)]
fn fast_num_to_val(n: f64) -> Value {
    if n.is_finite() && n.fract() == 0.0 && n >= INT48_MIN as f64 && n <= INT48_MAX as f64 {
        Value::from_i48_unchecked(n as i64)
    } else {
        Value::from_f64(n)
    }
}

fn fast_val_as_i48(v: Value, heap: &Heap) -> Option<i64> {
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
fn write_val_fast(v: Value, heap: &Heap, out: &mut [u8]) -> Option<usize> {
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
fn write_split_tok(
    heap: &mut Heap,
    vec: &mut Vec<Value>,
    out_idx: &mut usize,
    prev_len: usize,
    tok_bytes: &[u8],
) {
    let idx = *out_idx;
    let tlen = tok_bytes.len();
    if idx < prev_len {
        let old = vec[idx];
        if tlen <= 6 {
            if old.is_heap() {
                heap.release(old);
            }
            vec[idx] = unsafe { Value::from_small_bytes_unchecked(tok_bytes) };
        } else {
            let mut reused = false;
            if let Some(oid) = old.as_heap() {
                if heap.rc_of(oid) == 1 {
                    if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(oid) {
                        let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                        s.clear();
                        s.push_str(tok);
                        reused = true;
                    }
                }
            }
            if !reused {
                if old.is_heap() {
                    heap.release(old);
                }
                let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                vec[idx] = heap.alloc_str_slice(tok);
            }
        }
    } else if tlen <= 6 {
        vec.push(unsafe { Value::from_small_bytes_unchecked(tok_bytes) });
    } else {
        let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
        vec.push(heap.alloc_str_slice(tok));
    }
    *out_idx = idx + 1;
}

#[allow(clippy::too_many_arguments)]
struct FastReadlineCtx<'a> {
    hot_cells: [GcId; 3],
    container_ic4: &'a [(GlobalSigil, SymId, SymId, GcId); 4],
    ascii_str_cache: &'a mut Option<(GcId, u32, usize)>,
    pos_map_empty: bool,
    has_tied_containers: bool,
    cached_split_arr: &'a mut Option<GcId>,
}

#[inline(never)]
fn fast_readline_argv_op(
    dst: Reg,
    io_id: GcId,
    sub: &CompiledSub,
    mut ip: usize,
    heap: &mut Heap,
    regs: &mut [Value],
    ctx: &mut FastReadlineCtx<'_>,
) -> Option<usize> {
    let irs_cell = ctx.hot_cells[0];
    let underscore_cell = ctx.hot_cells[1];
    let lineno_cell = ctx.hot_cells[2];
    let container_ic4 = ctx.container_ic4;
    let ascii_str_cache = &mut *ctx.ascii_str_cache;
    let pos_map_empty = ctx.pos_map_empty;
    let has_tied_containers = ctx.has_tied_containers;
    let cached_split_arr = &mut *ctx.cached_split_arr;
    let nl_val = Value::from_small_str("\n").unwrap();
    if heap.cell_get(irs_cell) != nl_val {
        return None;
    }
    let ops = sub.ops.as_slice();
    let const_strs = sub.const_strs.as_slice();
    let ops_len = ops.len();
    let while_tail_def_reg = if ip + 2 < ops_len {
        match (ops[ip], ops[ip + 1], ops[ip + 2]) {
            (
                Op::StoreGlobal {
                    sigil: GlobalSigil::Scalar,
                    pkg: SymId::MAIN,
                    name: SymId::UNDERSCORE,
                    src: sc,
                },
                Op::IsDefined { dst: r_def, src: c },
                Op::JumpIfFalse { cond: jc, .. },
            ) if sc == dst && c == dst && jc == r_def => Some(r_def),
            _ => None,
        }
    } else {
        None
    };
    // General `-n -a` / `-n -a -F,` Readline + Split fusion: single pass over `io.raw_buf` into `$_` & `@F`!
    if let Some(r_def) = while_tail_def_reg {
        if ip + 5 < ops_len {
            let split_match = match (ops[ip + 3], ops[ip + 4], ops[ip + 5]) {
                (
                    Op::GetGlobalContainer { dst: r_arr, sigil: GlobalSigil::Array, pkg: arr_pkg, name: arr_name },
                    Op::LoadGlobal { dst: r_sr, sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: SymId::UNDERSCORE },
                    Op::SplitSpaceToArray { dst_arr: sa, src_str: ss },
                ) if sa == r_arr && ss == r_sr => Some((r_arr, r_sr, arr_pkg, arr_name, None)),
                (
                    Op::GetGlobalContainer { dst: r_arr, sigil: GlobalSigil::Array, pkg: arr_pkg, name: arr_name },
                    Op::LoadGlobal { dst: r_sr, sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: SymId::UNDERSCORE },
                    Op::SplitLitToArray { dst_arr: sa, src_str: ss, sep_idx },
                ) if sa == r_arr && ss == r_sr => {
                    let sep = const_strs[sep_idx as usize].as_bytes();
                    if sep.len() == 1 && sep[0].is_ascii() {
                        Some((r_arr, r_sr, arr_pkg, arr_name, Some(sep[0])))
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some((_r_arr, r_sr, arr_pkg, arr_name, sep_byte_opt)) = split_match {
                let arr_id_opt = container_ic4.iter().find_map(|e| {
                    if e.0 == GlobalSigil::Array && e.1 == arr_pkg && e.2 == arr_name {
                        Some(e.3)
                    } else {
                        None
                    }
                });
                if let Some(arr_id) = arr_id_opt {
                    if ascii_str_cache.is_some() {
                        *ascii_str_cache = None;
                    }
                    let mut line_scratch = std::mem::MaybeUninit::<[u8; 512]>::uninit();
                    let scratch_ptr = line_scratch.as_mut_ptr() as *mut u8;
                    let mut raw_line_info: Option<(usize, u64)> = None;
                    let mut at_eof = false;
                    if let Some(HeapObj::Io(io)) = heap.get_mut(io_id) {
                        if io.raw_pos >= io.raw_buf.len() {
                            if io.is_eof_reached {
                                at_eof = true;
                            } else {
                                match io.fill_raw_buf() {
                                    Ok(0) => at_eof = true,
                                    Ok(_) => {}
                                    Err(_) => {}
                                }
                            }
                        }
                        if !at_eof && io.raw_pos < io.raw_buf.len() {
                            let avail = &io.raw_buf[io.raw_pos..];
                            if let Some(nl_rel) = memchr::memchr(b'\n', avail) {
                                let line_len = nl_rel + 1;
                                if line_len <= 512 {
                                    let ok_ascii = io.raw_is_ascii || avail[..line_len].is_ascii();
                                    if ok_ascii {
                                        unsafe {
                                            std::ptr::copy_nonoverlapping(avail.as_ptr(), scratch_ptr, line_len);
                                        }
                                        io.raw_pos += line_len;
                                        io.lineno += 1;
                                        raw_line_info = Some((line_len, io.lineno));
                                    }
                                }
                            }
                        }
                    }
                    if at_eof {
                        heap.cell_set(underscore_cell, Value::UNDEF);
                        if heap.cell_get(lineno_cell).is_undef() {
                            heap.cell_set(lineno_cell, Value::ZERO);
                        }
                        let ds = &mut regs[dst as usize];
                        let old_d = *ds;
                        *ds = Value::UNDEF;
                        if old_d.is_heap() { heap.release(old_d); }
                        let rs = &mut regs[r_def as usize];
                        let old_r = *rs;
                        *rs = Value::FALSE;
                        if old_r.is_heap() { heap.release(old_r); }
                        let Op::JumpIfFalse { target, .. } = ops[ip + 2] else { return None; };
                        return Some(target as usize);
                    }
                    if let Some((line_len, lineno)) = raw_line_info {
                        let bytes = unsafe { std::slice::from_raw_parts(scratch_ptr, line_len) };
                        let line_str = unsafe { std::str::from_utf8_unchecked(bytes) };
                        let dst_val = regs[dst as usize];
                        let mut reused_rc2 = false;
                        let reusable_id = dst_val.as_heap().filter(|&id| {
                            if !matches!(heap.get(id), Some(HeapObj::Str(_))) {
                                return false;
                            }
                            let rc = heap.rc_of(id);
                            if rc == 1 {
                                true
                            } else if rc == 2 && heap.cell_get(underscore_cell) == dst_val {
                                reused_rc2 = true;
                                true
                            } else {
                                false
                            }
                        });
                        if let Some(sid) = reusable_id {
                            if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(sid) {
                                s.clear();
                                s.push_str(line_str);
                            }
                            if !reused_rc2 {
                                heap.cell_set(underscore_cell, dst_val);
                            }
                        } else {
                            let u_val = heap.cell_get(underscore_cell);
                            let u_reusable = u_val.as_heap().filter(|&id| {
                                matches!(heap.get(id), Some(HeapObj::Str(_))) && heap.rc_of(id) == 1
                            });
                            if let Some(uid) = u_reusable {
                                if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(uid) {
                                    s.clear();
                                    s.push_str(line_str);
                                }
                                heap.retain(u_val);
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = u_val;
                                if old.is_heap() { heap.release(old); }
                            } else {
                                let v = heap.alloc_str_val(line_str);
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = v;
                                if old.is_heap() { heap.release(old); }
                                heap.cell_set(underscore_cell, v);
                            }
                        }
                        if let Some(HeapObj::ScalarCell(ref mut lv)) = heap.get_mut(lineno_cell) {
                            let old_lv = *lv;
                            *lv = Value::from_i48_unchecked(lineno as i64);
                            if old_lv.is_heap() { heap.release(old_lv); }
                        }
                        let mut vec = if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
                            std::mem::take(a)
                        } else {
                            return None;
                        };
                        let prev_len = vec.len();
                        let mut out_idx = 0usize;
                        if let Some(sb) = sep_byte_opt {
                            let mut start = 0usize;
                            loop {
                                let mut p = start;
                                if line_len <= 128 {
                                    while p < line_len && unsafe { *bytes.get_unchecked(p) } != sb {
                                        p += 1;
                                    }
                                } else if let Some(rel) = memchr::memchr(sb, &bytes[start..]) {
                                    p = start + rel;
                                } else {
                                    p = line_len;
                                }
                                let tok_bytes = &bytes[start..p];
                                let at_end = p >= line_len;
                                if at_end && tok_bytes.is_empty() {
                                    let empty_v = Value::from_small_str("").unwrap();
                                    while out_idx > 0 && vec[out_idx - 1] == empty_v {
                                        out_idx -= 1;
                                    }
                                    break;
                                }
                                let tlen = tok_bytes.len();
                                if out_idx < prev_len {
                                    let old = vec[out_idx];
                                    if tlen <= 6 {
                                        if old.is_heap() { heap.release(old); }
                                        vec[out_idx] = unsafe { Value::from_small_bytes_unchecked(tok_bytes) };
                                    } else {
                                        let mut reused = false;
                                        if let Some(oid) = old.as_heap() {
                                            if heap.rc_of(oid) == 1 {
                                                if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(oid) {
                                                    let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                                                    s.clear();
                                                    s.push_str(tok);
                                                    reused = true;
                                                }
                                            }
                                        }
                                        if !reused {
                                            if old.is_heap() { heap.release(old); }
                                            let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                                            vec[out_idx] = heap.alloc_str_val(tok);
                                        }
                                    }
                                } else if tlen <= 6 {
                                    vec.push(unsafe { Value::from_small_bytes_unchecked(tok_bytes) });
                                } else {
                                    let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                                    vec.push(heap.alloc_str_val(tok));
                                }
                                out_idx += 1;
                                if at_end {
                                    break;
                                }
                                start = p + 1;
                            }
                        } else {
                            let mut i = 0usize;
                            while i < line_len {
                                while i < line_len && is_perl_ws(bytes[i]) {
                                    i += 1;
                                }
                                if i >= line_len { break; }
                                let st = i;
                                while i < line_len && !is_perl_ws(bytes[i]) {
                                    i += 1;
                                }
                                let tok_bytes = &bytes[st..i];
                                let tlen = tok_bytes.len();
                                if out_idx < prev_len {
                                    let old = vec[out_idx];
                                    if tlen <= 6 {
                                        if old.is_heap() { heap.release(old); }
                                        vec[out_idx] = unsafe { Value::from_small_bytes_unchecked(tok_bytes) };
                                    } else {
                                        let mut reused = false;
                                        if let Some(oid) = old.as_heap() {
                                            if heap.rc_of(oid) == 1 {
                                                if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(oid) {
                                                    let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                                                    s.clear();
                                                    s.push_str(tok);
                                                    reused = true;
                                                }
                                            }
                                        }
                                        if !reused {
                                            if old.is_heap() { heap.release(old); }
                                            let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                                            vec[out_idx] = heap.alloc_str_val(tok);
                                        }
                                    }
                                } else if tlen <= 6 {
                                    vec.push(unsafe { Value::from_small_bytes_unchecked(tok_bytes) });
                                } else {
                                    let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                                    vec.push(heap.alloc_str_val(tok));
                                }
                                out_idx += 1;
                            }
                        }
                        if out_idx < prev_len {
                            for k in out_idx..prev_len {
                                if vec[k].is_heap() { heap.release(vec[k]); }
                            }
                            vec.truncate(out_idx);
                        }
                        if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
                            *a = vec;
                        }
                        let rd = &mut regs[r_def as usize];
                        let old_rd = *rd;
                        *rd = Value::ONE;
                        if old_rd.is_heap() { heap.release(old_rd); }
                        let rs = &mut regs[r_sr as usize];
                        let old_rs = *rs;
                        *rs = Value::UNDEF;
                        if old_rs.is_heap() { heap.release(old_rs); }
                        return Some(ip + 6);
                    }
                }
            }
        }
        // General `while (<>) { my @arr = split(' ' | 'lit' | /lit/); ... }` fusion
        if ip + 5 < ops_len {
            let is_split_match = match (ops[ip + 3], ops[ip + 4], ops[ip + 5]) {
                (
                    Op::NewArray { dst: r_arr },
                    Op::LoadGlobal { dst: r_sr, sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: SymId::UNDERSCORE },
                    Op::SplitLitToArray { dst_arr: sa, src_str: ss, sep_idx },
                ) if sa == r_arr && ss == r_sr => {
                    let sep = const_strs[sep_idx as usize].as_bytes();
                    if !sep.is_empty() && sep.is_ascii() {
                        Some((r_arr, r_sr, Some(sep_idx)))
                    } else {
                        None
                    }
                }
                (
                    Op::NewArray { dst: r_arr },
                    Op::LoadGlobal { dst: r_sr, sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: SymId::UNDERSCORE },
                    Op::SplitSpaceToArray { dst_arr: sa, src_str: ss },
                ) if sa == r_arr && ss == r_sr => Some((r_arr, r_sr, None)),
                _ => None,
            };
            if let Some((r_arr, r_sr, sep_idx_opt)) = is_split_match {
                let mut line_scratch = std::mem::MaybeUninit::<[u8; 512]>::uninit();
                let scratch_ptr = line_scratch.as_mut_ptr() as *mut u8;
                let mut raw_line_info: Option<(usize, u64)> = None;
                let mut at_eof = false;
                if let Some(HeapObj::Io(io)) = heap.get_mut(io_id) {
                    if io.raw_pos >= io.raw_buf.len() {
                        if io.is_eof_reached {
                            at_eof = true;
                        } else {
                            match io.fill_raw_buf() {
                                Ok(0) => at_eof = true,
                                Ok(_) => {}
                                Err(_) => {}
                            }
                        }
                    }
                    if !at_eof && io.raw_pos < io.raw_buf.len() {
                        let avail = &io.raw_buf[io.raw_pos..];
                        if let Some(nl_rel) = memchr::memchr(b'\n', avail) {
                            let line_len = nl_rel + 1;
                            if line_len <= 512 {
                                let ok_ascii = io.raw_is_ascii || avail[..line_len].is_ascii();
                                if ok_ascii {
                                    unsafe {
                                        std::ptr::copy_nonoverlapping(avail.as_ptr(), scratch_ptr, line_len);
                                    }
                                    io.raw_pos += line_len;
                                    io.lineno += 1;
                                    raw_line_info = Some((line_len, io.lineno));
                                }
                            }
                        }
                    }
                }
                if at_eof {
                    if let Some(aid) = cached_split_arr.take() {
                        heap.release_id(aid);
                    }
                    heap.cell_set(underscore_cell, Value::UNDEF);
                    if heap.cell_get(lineno_cell).is_undef() {
                        heap.cell_set(lineno_cell, Value::ZERO);
                    }
                    let ds = &mut regs[dst as usize];
                    let old_d = *ds;
                    *ds = Value::UNDEF;
                    if old_d.is_heap() { heap.release(old_d); }
                    let rs = &mut regs[r_def as usize];
                    let old_r = *rs;
                    *rs = Value::FALSE;
                    if old_r.is_heap() { heap.release(old_r); }
                    let Op::JumpIfFalse { target, .. } = ops[ip + 2] else { return None; };
                    return Some(target as usize);
                }
                if let Some((line_len, lineno)) = raw_line_info {
                    if ascii_str_cache.is_some() {
                        *ascii_str_cache = None;
                    }
                    let bytes = unsafe { std::slice::from_raw_parts(scratch_ptr, line_len) };
                    let line_str = unsafe { std::str::from_utf8_unchecked(bytes) };
                    let dst_val = regs[dst as usize];
                    let mut reused_rc2 = false;
                    let reusable_id = dst_val.as_heap().filter(|&id| {
                        if !matches!(heap.get(id), Some(HeapObj::Str(_))) {
                            return false;
                        }
                        let rc = heap.rc_of(id);
                        if rc == 1 {
                            true
                        } else if rc == 2 && heap.cell_get(underscore_cell) == dst_val {
                            reused_rc2 = true;
                            true
                        } else {
                            false
                        }
                    });
                    if let Some(sid) = reusable_id {
                        if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(sid) {
                            s.clear();
                            s.push_str(line_str);
                        }
                        if !reused_rc2 {
                            heap.cell_set(underscore_cell, dst_val);
                        }
                    } else {
                        let u_val = heap.cell_get(underscore_cell);
                        let u_reusable = u_val.as_heap().filter(|&id| {
                            matches!(heap.get(id), Some(HeapObj::Str(_))) && heap.rc_of(id) == 1
                        });
                        if let Some(uid) = u_reusable {
                            if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(uid) {
                                s.clear();
                                s.push_str(line_str);
                            }
                            heap.retain(u_val);
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = u_val;
                            if old.is_heap() { heap.release(old); }
                        } else {
                            let v = heap.alloc_str_val(line_str);
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = v;
                            if old.is_heap() { heap.release(old); }
                            heap.cell_set(underscore_cell, v);
                        }
                    }
                    if let Some(HeapObj::ScalarCell(ref mut lv)) = heap.get_mut(lineno_cell) {
                        let old_lv = *lv;
                        *lv = Value::from_i48_unchecked(lineno as i64);
                        if old_lv.is_heap() { heap.release(old_lv); }
                    }
                    let mut reused_aid = None;
                    if let Some(cid) = cached_split_arr.take() {
                        if !has_tied_containers
                            && heap.rc_of(cid) == 1
                            && heap.blessed(cid).is_none()
                            && matches!(heap.get(cid), Some(HeapObj::Array(_)))
                        {
                            reused_aid = Some(cid);
                        } else {
                            heap.release_id(cid);
                        }
                    }
                    let mut vec = if let Some(aid) = reused_aid {
                        if let Some(HeapObj::Array(a)) = heap.get_mut(aid) {
                            std::mem::take(a)
                        } else {
                            unreachable!()
                        }
                    } else {
                        heap.take_scratch_vec()
                    };
                    let prev_len = vec.len();
                    let mut out_idx = 0usize;
                    if let Some(sep_idx) = sep_idx_opt {
                        let sep = const_strs[sep_idx as usize].as_bytes();
                        let sep_len = sep.len();
                        let mut start = 0usize;
                        if sep_len == 1 {
                            let sb = sep[0];
                            loop {
                                let mut p = start;
                                if line_len <= 128 {
                                    while p < line_len && unsafe { *bytes.get_unchecked(p) } != sb {
                                        p += 1;
                                    }
                                } else if let Some(rel) = memchr::memchr(sb, &bytes[start..]) {
                                    p = start + rel;
                                } else {
                                    p = line_len;
                                }
                                let tok_bytes = &bytes[start..p];
                                let at_end = p >= line_len;
                                if at_end && tok_bytes.is_empty() {
                                    let empty_v = Value::from_small_str("").unwrap();
                                    while out_idx > 0 && vec[out_idx - 1] == empty_v {
                                        out_idx -= 1;
                                    }
                                    break;
                                }
                                write_split_tok(heap, &mut vec, &mut out_idx, prev_len, tok_bytes);
                                if at_end {
                                    break;
                                }
                                start = p + 1;
                            }
                        } else {
                            let mut non_empty_len = 0usize;
                            while start <= line_len {
                                let next_pos = bytes[start..].windows(sep_len).position(|w| w == sep);
                                let end = match next_pos {
                                    Some(rel) => start + rel,
                                    None => line_len,
                                };
                                let tok_bytes = &bytes[start..end];
                                let tlen = tok_bytes.len();
                                write_split_tok(heap, &mut vec, &mut out_idx, prev_len, tok_bytes);
                                if tlen > 0 {
                                    non_empty_len = out_idx;
                                }
                                match next_pos {
                                    Some(_) => start = end + sep_len,
                                    None => break,
                                }
                            }
                            out_idx = non_empty_len;
                        }
                    } else {
                        let mut i = 0usize;
                        while i < line_len {
                            while i < line_len && is_perl_ws(bytes[i]) {
                                i += 1;
                            }
                            if i >= line_len { break; }
                            let st = i;
                            while i < line_len && !is_perl_ws(bytes[i]) {
                                i += 1;
                            }
                            let tok_bytes = &bytes[st..i];
                            write_split_tok(heap, &mut vec, &mut out_idx, prev_len, tok_bytes);
                        }
                    }
                    if out_idx < vec.len() {
                        for k in out_idx..vec.len() {
                            if vec[k].is_heap() {
                                heap.release(vec[k]);
                            }
                        }
                        vec.truncate(out_idx);
                    }
                    let rd = &mut regs[r_def as usize];
                    let old_rd = *rd;
                    *rd = Value::ONE;
                    if old_rd.is_heap() { heap.release(old_rd); }
                    let arr_id = if let Some(aid) = reused_aid {
                        if let Some(HeapObj::Array(a)) = heap.get_mut(aid) {
                            *a = vec;
                        }
                        aid
                    } else {
                        heap.alloc(HeapObj::Array(vec))
                    };
                    if !has_tied_containers {
                        heap.retain_id(arr_id);
                        *cached_split_arr = Some(arr_id);
                    }
                    let ra = &mut regs[r_arr as usize];
                    let old_ra = *ra;
                    *ra = Value::from_heap(arr_id);
                    if old_ra.is_heap() { heap.release(old_ra); }
                    if r_sr != r_arr && r_sr != r_def && r_sr != dst {
                        let rs = &mut regs[r_sr as usize];
                        let old_rs = *rs;
                        *rs = Value::UNDEF;
                        if old_rs.is_heap() { heap.release(old_rs); }
                    }
                    return Some(ip + 6);
                }
            }
        }
    }
    // General `while (defined($_ = <>))` + `LoadGlobal($_)` buffer reuse (keeps rc == 3 intact!).
    if let Some(r_def) = while_tail_def_reg {
        if ip + 3 < ops_len {
            if let Op::LoadGlobal {
                dst: r_u,
                sigil: GlobalSigil::Scalar,
                pkg: SymId::MAIN,
                name: SymId::UNDERSCORE,
            } = ops[ip + 3]
            {
                if r_u != dst && r_u != r_def {
                    let dst_val = regs[dst as usize];
                    if let Some(sid) = dst_val.as_heap() {
                        if matches!(heap.get(sid), Some(HeapObj::Str(_)))
                            && heap.rc_of(sid) == 3
                            && heap.cell_get(underscore_cell) == dst_val
                            && regs[r_u as usize] == dst_val
                        {
                            let at_eof = if let Some(HeapObj::Io(io)) = heap.get_mut(io_id) {
                                if io.raw_pos < io.raw_buf.len() {
                                    false
                                } else if io.is_eof_reached {
                                    true
                                } else {
                                    !matches!(io.fill_raw_buf(), Ok(n) if n > 0)
                                }
                            } else {
                                true
                            };
                            if !at_eof {
                                let mut tmp = String::new();
                                if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(sid) {
                                    std::mem::swap(s, &mut tmp);
                                }
                                let (got, lineno) = if let Some(HeapObj::Io(io)) = heap.get_mut(io_id) {
                                    let g = io.read_line_into(&mut tmp).unwrap_or(false);
                                    (g, io.lineno)
                                } else {
                                    (false, 0)
                                };
                                if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(sid) {
                                    std::mem::swap(s, &mut tmp);
                                }
                                if got {
                                    if let Some(HeapObj::ScalarCell(ref mut lv)) = heap.get_mut(lineno_cell) {
                                        if !lv.is_heap() {
                                            *lv = Value::from_i48_unchecked(lineno as i64);
                                        } else {
                                            let old_lv = *lv;
                                            *lv = Value::from_i48_unchecked(lineno as i64);
                                            heap.release(old_lv);
                                        }
                                    }
                                    let ds = &mut regs[r_def as usize];
                                    let old_d = *ds;
                                    *ds = Value::ONE;
                                    if old_d.is_heap() { heap.release(old_d); }
                                    return Some(ip + 4);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // Reuse `$_` buffer directly when uniquely owned in `while (defined($_ = <>))` (keeps rc == 1 for `chomp`).
    if let Some(r_def) = while_tail_def_reg {
        if pos_map_empty {
            *ascii_str_cache = None;
            let u_val = heap.cell_get(underscore_cell);
            if let Some(uid) = u_val.as_heap().filter(|&id| {
                matches!(heap.get(id), Some(HeapObj::Str(_))) && heap.rc_of(id) == 1
            }) {
                let at_eof = if let Some(HeapObj::Io(io)) = heap.get_mut(io_id) {
                    if io.raw_pos < io.raw_buf.len() {
                        false
                    } else if io.is_eof_reached {
                        true
                    } else {
                        !matches!(io.fill_raw_buf(), Ok(n) if n > 0)
                    }
                } else {
                    true
                };
                if at_eof {
                    if let Some(aid) = cached_split_arr.take() {
                        heap.release_id(aid);
                    }
                    heap.cell_set(underscore_cell, Value::UNDEF);
                    if heap.cell_get(lineno_cell).is_undef() {
                        heap.cell_set(lineno_cell, Value::ZERO);
                    }
                    let ds = &mut regs[dst as usize];
                    let old_d = *ds;
                    *ds = Value::UNDEF;
                    if old_d.is_heap() { heap.release(old_d); }
                    let rs = &mut regs[r_def as usize];
                    let old_r = *rs;
                    *rs = Value::FALSE;
                    if old_r.is_heap() { heap.release(old_r); }
                    let Op::JumpIfFalse { target, .. } = ops[ip + 2] else { return None; };
                    return Some(target as usize);
                }
                let mut tmp = String::new();
                if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(uid) {
                    std::mem::swap(s, &mut tmp);
                }
                let (got, lineno) = if let Some(HeapObj::Io(io)) = heap.get_mut(io_id) {
                    let g = io.read_line_into(&mut tmp).unwrap_or(false);
                    (g, io.lineno)
                } else {
                    (false, 0)
                };
                if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(uid) {
                    std::mem::swap(s, &mut tmp);
                }
                if got {
                    if let Some(HeapObj::ScalarCell(ref mut lv)) = heap.get_mut(lineno_cell) {
                        if !lv.is_heap() {
                            *lv = Value::from_i48_unchecked(lineno as i64);
                        } else {
                            let old_lv = *lv;
                            *lv = Value::from_i48_unchecked(lineno as i64);
                            heap.release(old_lv);
                        }
                    }
                    let ds = &mut regs[dst as usize];
                    let old_d = *ds;
                    *ds = Value::UNDEF;
                    if old_d.is_heap() { heap.release(old_d); }
                    let rs = &mut regs[r_def as usize];
                    let old_r = *rs;
                    *rs = Value::ONE;
                    if old_r.is_heap() { heap.release(old_r); }
                    return Some(ip + 3);
                }
            }
        }
    }
    let dst_val = regs[dst as usize];
    let next_is_store_underscore = while_tail_def_reg.is_some()
        || (ip < ops_len
            && matches!(
                ops[ip],
                Op::StoreGlobal {
                    sigil: GlobalSigil::Scalar,
                    pkg: SymId::MAIN,
                    name: SymId::UNDERSCORE,
                    src,
                } if src == dst
            ));
    let existing_id = dst_val.as_heap().filter(|&id| {
        if !matches!(heap.get(id), Some(HeapObj::Str(_))) {
            return false;
        }
        let rc = heap.rc_of(id);
        rc == 1
            || (next_is_store_underscore
                && rc == 2
                && heap.cell_get(underscore_cell) == dst_val)
    });
    if let Some(sid) = existing_id {
        let mut tmp = String::new();
        if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(sid) {
            std::mem::swap(s, &mut tmp);
        }
        let (got, lineno) = if let Some(HeapObj::Io(io)) = heap.get_mut(io_id) {
            let g = io.read_line_into(&mut tmp).unwrap_or(false);
            (g, io.lineno)
        } else {
            (false, 0)
        };
        if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(sid) {
            std::mem::swap(s, &mut tmp);
        }
        if got {
            if let Some(HeapObj::ScalarCell(ref mut lv)) = heap.get_mut(lineno_cell) {
                if !lv.is_heap() {
                    *lv = Value::from_i48_unchecked(lineno as i64);
                } else {
                    let old_lv = *lv;
                    *lv = Value::from_i48_unchecked(lineno as i64);
                    heap.release(old_lv);
                }
            }
            if let Some(r_def) = while_tail_def_reg {
                let ds = &mut regs[r_def as usize];
                let old_d = *ds;
                *ds = Value::ONE;
                if old_d.is_heap() { heap.release(old_d); }
                ip += 3;
            } else if next_is_store_underscore {
                ip += 1;
                if ip < ops_len {
                    if let Op::JumpIfDefined { cond, target } = ops[ip] {
                        if cond == dst {
                            ip = target as usize;
                        }
                    }
                }
            }
            return Some(ip);
        }
    } else {
        let mut line = heap.take_scratch_str();
        let (got, lineno) = if let Some(HeapObj::Io(io)) = heap.get_mut(io_id) {
            let g = io.read_line_into(&mut line).unwrap_or(false);
            (g, io.lineno)
        } else {
            (false, 0)
        };
        if got {
            let nv = heap.alloc_str(line);
            if let Some(HeapObj::ScalarCell(ref mut lv)) = heap.get_mut(lineno_cell) {
                if !lv.is_heap() {
                    *lv = Value::from_i48_unchecked(lineno as i64);
                } else {
                    let old_lv = *lv;
                    *lv = Value::from_i48_unchecked(lineno as i64);
                    heap.release(old_lv);
                }
            }
            if let Some(r_def) = while_tail_def_reg {
                heap.cell_set(underscore_cell, nv);
                heap.release(nv);
                let ds0 = &mut regs[dst as usize];
                let old0 = *ds0;
                *ds0 = Value::UNDEF;
                if old0.is_heap() { heap.release(old0); }
                let ds = &mut regs[r_def as usize];
                let old_d = *ds;
                *ds = Value::ONE;
                if old_d.is_heap() { heap.release(old_d); }
                ip += 3;
            } else {
                let slot = &mut regs[dst as usize];
                let old = *slot;
                *slot = nv;
                if old.is_heap() {
                    heap.release(old);
                }
                if next_is_store_underscore {
                    heap.cell_set(underscore_cell, nv);
                    ip += 1;
                    if ip < ops_len {
                        if let Op::JumpIfDefined { cond, target } = ops[ip] {
                            if cond == dst {
                                ip = target as usize;
                            }
                        }
                    }
                }
            }
            return Some(ip);
        }
    }
    None
}

#[inline(never)]
fn fast_split_space_to_array(heap: &mut Heap, arr_v: Value, str_v: Value) -> bool {
    let Some(arr_id) = arr_v.as_heap() else {
        return false;
    };
    let mut sbuf = std::mem::MaybeUninit::<[u8; 512]>::uninit();
    let sbuf_ptr = sbuf.as_mut_ptr() as *mut u8;
    let mut ok = false;
    let mut sl = 0usize;
    if let Some((b, l)) = str_v.as_small_str() {
        unsafe {
            std::ptr::copy_nonoverlapping(b.as_ptr(), sbuf_ptr, l);
        }
        sl = l;
        ok = true;
    } else if let Some(sid) = str_v.as_heap() {
        if let Some(HeapObj::Str(s)) = heap.get(sid) {
            if s.len() <= 512 {
                unsafe {
                    std::ptr::copy_nonoverlapping(s.as_ptr(), sbuf_ptr, s.len());
                }
                sl = s.len();
                ok = true;
            }
        }
    }
    if !ok {
        return false;
    }
    let mut vec = if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
        std::mem::take(a)
    } else {
        return false;
    };
    let prev_len = vec.len();
    let bytes = unsafe { std::slice::from_raw_parts(sbuf_ptr, sl) };
    let mut i = 0usize;
    let mut out_idx = 0usize;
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
        let tok_bytes = &bytes[start..i];
        let tlen = tok_bytes.len();
        if out_idx < prev_len {
            let old = vec[out_idx];
            if tlen <= 6 {
                if old.is_heap() {
                    heap.release(old);
                }
                vec[out_idx] = unsafe { Value::from_small_bytes_unchecked(tok_bytes) };
                out_idx += 1;
                continue;
            }
            if let Some(oid) = old.as_heap() {
                if heap.rc_of(oid) == 1 {
                    if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(oid) {
                        let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                        s.clear();
                        s.push_str(tok);
                        out_idx += 1;
                        continue;
                    }
                }
            }
            if old.is_heap() {
                heap.release(old);
            }
            let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
            vec[out_idx] = heap.alloc_str_val(tok);
        } else if tlen <= 6 {
            vec.push(unsafe { Value::from_small_bytes_unchecked(tok_bytes) });
        } else {
            let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
            vec.push(heap.alloc_str_val(tok));
        }
        out_idx += 1;
    }
    if out_idx < prev_len {
        for k in out_idx..prev_len {
            if vec[k].is_heap() {
                heap.release(vec[k]);
            }
        }
        vec.truncate(out_idx);
    }
    if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
        *a = vec;
    }
    true
}

#[inline(never)]
fn fast_split_lit_to_array(
    heap: &mut Heap,
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    arr_v: Value,
    str_v: Value,
    sep: &[u8],
) -> bool {
    let (Some(arr_id), true) = (arr_v.as_heap(), !sep.is_empty()) else {
        return false;
    };
    if sep.len() == 1 {
        let mut small_arr = [Value::UNDEF; 16];
        let mut small_cnt = usize::MAX;
        let mut sbuf_tiny = [0u8; 8];
        let bytes_opt: Option<&[u8]> = if let Some((b, l)) = str_v.as_small_str() {
            sbuf_tiny[..l].copy_from_slice(&b[..l]);
            Some(&sbuf_tiny[..l])
        } else if let Some(sid) = str_v.as_heap() {
            if let Some(HeapObj::Str(s)) = heap.get(sid) {
                Some(s.as_bytes())
            } else {
                None
            }
        } else {
            None
        };
        if let Some(bytes) = bytes_opt {
            if bytes.len() <= 128
                && matches!(heap.get(arr_id), Some(HeapObj::Array(a)) if a.is_empty())
            {
                let sb = sep[0];
                let sl = bytes.len();
                let mut start = 0usize;
                let mut cnt = 0usize;
                let mut fits = true;
                let mut pos = 0usize;
                while pos < sl {
                    if bytes[pos] == sb {
                        let tok = &bytes[start..pos];
                        if tok.len() <= 6 && cnt < 16 {
                            small_arr[cnt] = unsafe { Value::from_small_bytes_unchecked(tok) };
                            cnt += 1;
                            start = pos + 1;
                        } else {
                            fits = false;
                            break;
                        }
                    }
                    pos += 1;
                }
                if fits && start <= sl {
                    let tok = &bytes[start..];
                    if tok.len() <= 6 && cnt < 16 {
                        small_arr[cnt] = unsafe { Value::from_small_bytes_unchecked(tok) };
                        cnt += 1;
                    } else {
                        fits = false;
                    }
                }
                if fits {
                    let empty_v = Value::from_small_str("").unwrap();
                    while cnt > 0 && small_arr[cnt - 1] == empty_v {
                        cnt -= 1;
                    }
                    small_cnt = cnt;
                }
            }
        }
        if small_cnt != usize::MAX {
            if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
                a.extend_from_slice(&small_arr[..small_cnt]);
                return true;
            }
            return false;
        }
    }
    let mut sbuf = std::mem::MaybeUninit::<[u8; 512]>::uninit();
    let sbuf_ptr = sbuf.as_mut_ptr() as *mut u8;
    let mut ok = false;
    let mut sl = 0usize;
    if let Some((b, l)) = str_v.as_small_str() {
        unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), sbuf_ptr, l); }
        sl = l;
        ok = true;
    } else if let Some(sid) = str_v.as_heap() {
        if let Some(HeapObj::Str(s)) = heap.get(sid) {
            if s.len() <= 512 {
                unsafe { std::ptr::copy_nonoverlapping(s.as_ptr(), sbuf_ptr, s.len()); }
                sl = s.len();
                ok = true;
            }
        }
    }
    if !ok {
        return false;
    }
    let mut vec = if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
        std::mem::take(a)
    } else {
        return false;
    };
    let prev_len = vec.len();
    let bytes = unsafe { std::slice::from_raw_parts(sbuf_ptr, sl) };
    let mut start = 0usize;
    let sep_len = sep.len();
    if prev_len == 0 && sep_len == 1 {
        let sb = sep[0];
        if sl <= 128 {
            let mut pos = 0usize;
            while pos < sl {
                if bytes[pos] == sb {
                    let tok_bytes = &bytes[start..pos];
                    let sv = if tok_bytes.len() <= 6 {
                        unsafe { Value::from_small_bytes_unchecked(tok_bytes) }
                    } else {
                        let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                        heap.alloc_str_val(tok)
                    };
                    vec.push(sv);
                    start = pos + 1;
                }
                pos += 1;
            }
        } else {
            while let Some(rel) = memchr::memchr(sb, &bytes[start..]) {
                let tok_bytes = &bytes[start..start + rel];
                let sv = if tok_bytes.len() <= 6 {
                    unsafe { Value::from_small_bytes_unchecked(tok_bytes) }
                } else {
                    let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                    heap.alloc_str_val(tok)
                };
                vec.push(sv);
                start += rel + 1;
            }
        }
        if start <= sl {
            let tok_bytes = &bytes[start..];
            let sv = if tok_bytes.len() <= 6 {
                unsafe { Value::from_small_bytes_unchecked(tok_bytes) }
            } else {
                let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                heap.alloc_str_val(tok)
            };
            vec.push(sv);
        }
        let empty_v = Value::from_small_str("").unwrap();
        while vec.last() == Some(&empty_v) {
            vec.pop();
        }
    } else {
        let mut out_idx = 0usize;
        let mut push_tok = |tok_bytes: &[u8]| {
            let tlen = tok_bytes.len();
            if out_idx < prev_len {
                let old = vec[out_idx];
                if tlen <= 6 {
                    if old.is_heap() { heap.release(old); }
                    vec[out_idx] = unsafe { Value::from_small_bytes_unchecked(tok_bytes) };
                    out_idx += 1;
                    return;
                }
                if let Some(oid) = old.as_heap() {
                    if heap.rc_of(oid) == 1 {
                        if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(oid) {
                            *ascii_str_cache = None;
                            let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                            s.clear();
                            s.push_str(tok);
                            out_idx += 1;
                            return;
                        }
                    }
                }
                if old.is_heap() { heap.release(old); }
                let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                vec[out_idx] = heap.alloc_str_val(tok);
            } else {
                let sv = if tlen <= 6 {
                    unsafe { Value::from_small_bytes_unchecked(tok_bytes) }
                } else {
                    let tok = unsafe { std::str::from_utf8_unchecked(tok_bytes) };
                    heap.alloc_str_val(tok)
                };
                vec.push(sv);
            }
            out_idx += 1;
        };
        if sep_len == 1 {
            let sb = sep[0];
            while let Some(rel) = memchr::memchr(sb, &bytes[start..]) {
                push_tok(&bytes[start..start + rel]);
                start += rel + 1;
            }
        } else {
            for pos in memchr::memmem::find_iter(bytes, sep) {
                if pos >= start {
                    push_tok(&bytes[start..pos]);
                    start = pos + sep_len;
                }
            }
        }
        if start <= sl {
            push_tok(&bytes[start..]);
        }
        let empty_v = Value::from_small_str("").unwrap();
        while out_idx > 0 && vec[out_idx - 1] == empty_v {
            out_idx -= 1;
        }
        if out_idx < prev_len {
            for ov in vec.drain(out_idx..) {
                if ov.is_heap() { heap.release(ov); }
            }
        }
    }
    if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
        *a = vec;
    } else {
        for ov in vec {
            if ov.is_heap() { heap.release(ov); }
        }
    }
    true
}

#[inline(always)]
fn resolve_fast_pos_key(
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
#[inline]
fn resolve_effective_call_ctx(
    ops: &[Op],
    ip: usize,
    dst: Reg,
    ctx: Context,
    caller_ctx: Context,
) -> Context {
    if ctx != Context::List || caller_ctx == Context::List {
        return ctx;
    }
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

#[inline(never)]
fn fast_deref_lvalue_elem(heap: &Heap, id: GcId) -> Option<Value> {
    let Some(HeapObj::LvalueElem { container, key, is_hash }) = heap.get(id) else {
        return None;
    };
    let (cid, kv, is_h) = (*container, *key, *is_hash);
    if is_h {
        if let Some(HeapObj::Hash(h)) = heap.get(cid) {
            if let Some((b, l)) = kv.as_small_str() {
                let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                return Some(h.get_by_val(kv, s).unwrap_or(Value::UNDEF));
            }
            if let Some(sid) = kv.as_heap() {
                if let Some(HeapObj::Str(s)) = heap.get(sid) {
                    return Some(h.get_str(s.as_str()).unwrap_or(Value::UNDEF));
                }
            }
        }
        None
    } else if let Some(HeapObj::Array(a)) = heap.get(cid) {
        let idx = kv.as_inline_int()?;
        let len = a.len() as i64;
        let eff = if idx < 0 { len + idx } else { idx };
        if eff >= 0 && eff < len {
            Some(a[eff as usize])
        } else {
            Some(Value::UNDEF)
        }
    } else {
        None
    }
}

#[inline(never)]
fn fast_push_lvalue_elem(
    regs: &[Value],
    target: Reg,
    key: Reg,
    is_hash: bool,
    list_buf: &mut Vec<Value>,
    heap: &mut Heap,
) -> bool {
    let tv = regs[target as usize];
    if tv.is_undef() {
        return false;
    }
    let Some(cid) = tv.as_ref_target(heap).or_else(|| tv.as_heap()) else {
        return false;
    };
    let kv = regs[key as usize];
    heap.retain_id(cid);
    if kv.is_heap() {
        heap.retain(kv);
    }
    let eid = heap.alloc(HeapObj::LvalueElem {
        container: cid,
        key: kv,
        is_hash,
    });
    list_buf.push(Value::from_heap(eid));
    true
}

#[inline(never)]
fn fast_array_extend_list(
    regs: &[Value],
    arr: Reg,
    list_buf: &mut Vec<Value>,
    heap: &mut Heap,
    isa_array_mask: u64,
) -> bool {
    let av = regs[arr as usize];
    let Some(tid) = av.as_ref_target(heap).or_else(|| av.as_heap()) else {
        return false;
    };
    if (isa_array_mask & (1u64 << (tid.0 & 63))) != 0 {
        return false;
    }
    if let Some(HeapObj::Array(a)) = heap.get_mut(tid) {
        if !list_buf.is_empty() {
            a.extend(list_buf.drain(..));
        }
        return true;
    }
    false
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_match_regex_dyn_op(
    sub: &CompiledSub,
    flags_str: u16,
    pat_reg: Reg,
    target: Reg,
    negated: bool,
    prev_op: Option<Op>,
    regs: &mut [Value],
    base: usize,
    upvalues: &[GcId],
    scalar_ic4: &[(SymId, SymId, GcId); 4],
    heap: &mut Heap,
    pos_map: &mut PosTable,
    last_match_pos: &mut usize,
    last_captures: &mut CaptureBuf,
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    bytes_capture_locs: &mut Option<(usize, regex::bytes::CaptureLocations)>,
) -> Option<Value> {
    if !sub.const_strs.get(flags_str as usize).map(|s| s.is_empty()).unwrap_or(true) {
        return None;
    }
    let rx = regs[pat_reg as usize].as_heap().and_then(|id| {
        if let Some(HeapObj::Regex(rx)) = heap.get(id) {
            Some(Rc::clone(rx))
        } else {
            None
        }
    })?;
    fast_match_regex_op(
        &rx,
        target,
        negated,
        prev_op,
        regs,
        base,
        upvalues,
        scalar_ic4,
        heap,
        pos_map,
        last_match_pos,
        last_captures,
        ascii_str_cache,
        bytes_capture_locs,
    )
}

#[inline(never)]
fn fast_match_regex_op(
    rx: &CompiledRegex,
    target: Reg,
    negated: bool,
    prev_op: Option<Op>,
    regs: &mut [Value],
    base: usize,
    upvalues: &[GcId],
    scalar_ic4: &[(SymId, SymId, GcId); 4],
    heap: &mut Heap,
    pos_map: &mut PosTable,
    last_match_pos: &mut usize,
    last_captures: &mut CaptureBuf,
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    bytes_capture_locs: &mut Option<(usize, regex::bytes::CaptureLocations)>,
) -> Option<Value> {
    if rx.flags.global && rx.capture_names.is_empty() {
        if !rx.flags.keep_pos {
            if let RegexBackend::BytesFast { re, .. } = &rx.backend {
                if re.captures_len() == 1 {
                    if let Some(matched) = exec_match_bytes_global_fast(
                        re,
                        regs,
                        base,
                        target,
                        prev_op,
                        upvalues,
                        scalar_ic4,
                        heap,
                        pos_map,
                        last_match_pos,
                        last_captures,
                        ascii_str_cache,
                    ) {
                        return Some(Value::from_bool(matched ^ negated));
                    }
                }
            }
        }
        let tv = regs[target as usize];
        let mut sstr_buf = [0u8; 8];
        let text_opt: Option<&str> = if let Some((b, l)) = tv.as_small_str() {
            sstr_buf[..l].copy_from_slice(&b[..l]);
            Some(unsafe { std::str::from_utf8_unchecked(&sstr_buf[..l]) })
        } else if let Some(id) = tv.as_heap() {
            match heap.get(id) {
                Some(HeapObj::Str(s)) => Some(s.as_str()),
                _ => None,
            }
        } else {
            None
        };
        if let Some(text_ref) = text_opt {
            let known_ascii = if tv.is_small_str() {
                Some(text_ref.is_ascii())
            } else if let Some(sid) = tv.as_heap() {
                let sgen = heap.slot_gen(sid);
                let slen = text_ref.len();
                if *ascii_str_cache == Some((sid, sgen, slen)) {
                    Some(true)
                } else if text_ref.is_ascii() {
                    *ascii_str_cache = Some((sid, sgen, slen));
                    Some(true)
                } else {
                    Some(false)
                }
            } else {
                None
            };
            if let Some(pos_info) = resolve_fast_pos_key(
                prev_op,
                regs,
                base,
                target,
                tv,
                text_ref.len(),
                upvalues,
                scalar_ic4,
                heap,
            ) {
                let (matched, _) = exec_match_scalar_borrowed(
                    rx,
                    text_ref,
                    Some(pos_info),
                    false,
                    last_captures,
                    last_match_pos,
                    pos_map,
                    bytes_capture_locs,
                    known_ascii,
                );
                return Some(Value::from_bool(matched ^ negated));
            }
        }
        return None;
    }
    if rx.flags.global
        || rx.flags.keep_pos
        || (!pos_map.is_empty() && rx.pattern.contains("\\G"))
        || rx.capture_names.iter().any(|n| n.is_some())
    {
        return None;
    }
    let matched_opt = match &rx.backend {
        RegexBackend::Literal(finder) => {
            let tv = regs[target as usize];
            let res = if let Some((b, l)) = tv.as_small_str() {
                Some(finder.find(&b[..l]).is_some())
            } else if let Some(id) = tv.as_heap() {
                match heap.get(id) {
                    Some(HeapObj::Str(s)) => Some(finder.find(s.as_bytes()).is_some()),
                    _ => None,
                }
            } else {
                None
            };
            if res == Some(true) {
                last_captures.clear();
            }
            res
        }
        RegexBackend::ExactLiteral(lit) => {
            let tv = regs[target as usize];
            let check = |hay: &[u8]| -> bool {
                hay == lit.as_ref()
                    || (hay.len() == lit.len() + 1
                        && hay[lit.len()] == b'\n'
                        && &hay[..lit.len()] == lit.as_ref())
            };
            let res = if let Some((b, l)) = tv.as_small_str() {
                Some(check(&b[..l]))
            } else if tv.is_inline_int() {
                let mut buf = [0u8; 24];
                write_val_fast(tv, heap, &mut buf).map(|l| check(&buf[..l]))
            } else if let Some(id) = tv.as_heap() {
                match heap.get(id) {
                    Some(HeapObj::Str(s)) => Some(check(s.as_bytes())),
                    _ => None,
                }
            } else {
                None
            };
            if res == Some(true) {
                last_captures.clear();
            }
            res
        }
        RegexBackend::LiteralPrefix(lit) => {
            let tv = regs[target as usize];
            let res = if let Some((b, l)) = tv.as_small_str() {
                Some(b[..l].starts_with(lit))
            } else if let Some(id) = tv.as_heap() {
                match heap.get(id) {
                    Some(HeapObj::Str(s)) => Some(s.as_bytes().starts_with(lit)),
                    _ => None,
                }
            } else {
                None
            };
            if res == Some(true) {
                last_captures.clear();
            }
            res
        }
        RegexBackend::LiteralSuffix(lit) => {
            let tv = regs[target as usize];
            let check = |hay: &[u8]| -> bool {
                hay.ends_with(lit)
                    || (hay.ends_with(b"\n") && hay[..hay.len() - 1].ends_with(lit))
            };
            let res = if let Some((b, l)) = tv.as_small_str() {
                Some(check(&b[..l]))
            } else if let Some(id) = tv.as_heap() {
                match heap.get(id) {
                    Some(HeapObj::Str(s)) => Some(check(s.as_bytes())),
                    _ => None,
                }
            } else {
                None
            };
            if res == Some(true) {
                last_captures.clear();
            }
            res
        }
        RegexBackend::AnchoredClassCapture {
            prefix,
            suffix,
            finder,
            anchor_is_prefix,
            class,
        } => {
            let tv = regs[target as usize];
            let mut sstr_buf = [0u8; 8];
            let s_opt = if let Some((b, l)) = tv.as_small_str() {
                sstr_buf[..l].copy_from_slice(&b[..l]);
                Some(unsafe { std::str::from_utf8_unchecked(&sstr_buf[..l]) })
            } else if let Some(id) = tv.as_heap() {
                match heap.get(id) {
                    Some(HeapObj::Str(s)) => Some(s.as_str()),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(s) = s_opt {
                if let Some((_, (cs, ce))) = crate::regex_engine::match_anchored_class(
                    s.as_bytes(),
                    prefix,
                    suffix,
                    finder,
                    *anchor_is_prefix,
                    class,
                ) {
                    last_captures.set_len(1);
                    last_captures.set(0, Some(&s[cs..ce]));
                    Some(true)
                } else {
                    Some(false)
                }
            } else {
                None
            }
        }
        RegexBackend::TwoClassCapture {
            class1,
            sep,
            class2,
            ..
        } if !rx.flags.global => {
            let tv = regs[target as usize];
            let mut sstr_buf = [0u8; 8];
            let s_opt = if let Some((b, l)) = tv.as_small_str() {
                sstr_buf[..l].copy_from_slice(&b[..l]);
                Some(unsafe { std::str::from_utf8_unchecked(&sstr_buf[..l]) })
            } else if let Some(id) = tv.as_heap() {
                match heap.get(id) {
                    Some(HeapObj::Str(s)) => Some(s.as_str()),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(s) = s_opt {
                if s.is_ascii() {
                    if let Some((_, (c1s, c1e), (c2s, c2e))) =
                        crate::regex_engine::match_two_class_at(
                            s.as_bytes(),
                            0,
                            class1,
                            sep,
                            class2,
                        )
                    {
                        last_captures.set_len(2);
                        last_captures.set(0, Some(&s[c1s..c1e]));
                        last_captures.set(1, Some(&s[c2s..c2e]));
                        Some(true)
                    } else {
                        Some(false)
                    }
                } else {
                    None
                }
            } else {
                None
            }
        }
        RegexBackend::BytesFast { re, .. } if !rx.flags.global => {
            let tv = regs[target as usize];
            let mut sstr_buf = [0u8; 24];
            let s_opt = if let Some((b, l)) = tv.as_small_str() {
                sstr_buf[..l].copy_from_slice(&b[..l]);
                let ss = unsafe { std::str::from_utf8_unchecked(&sstr_buf[..l]) };
                if ss.is_ascii() { Some(ss) } else { None }
            } else if tv.is_inline_int() {
                write_val_fast(tv, heap, &mut sstr_buf).map(|l| unsafe {
                    std::str::from_utf8_unchecked(&sstr_buf[..l])
                })
            } else if let Some(id) = tv.as_heap() {
                match heap.get(id) {
                    Some(HeapObj::Str(s)) => {
                        let sgen = heap.slot_gen(id);
                        let slen = s.len();
                        let ok = if *ascii_str_cache == Some((id, sgen, slen)) {
                            true
                        } else if s.is_ascii() {
                            *ascii_str_cache = Some((id, sgen, slen));
                            true
                        } else {
                            false
                        };
                        if ok { Some(s.as_str()) } else { None }
                    }
                    _ => None,
                }
            } else {
                None
            };
            if let Some(s) = s_opt {
                let sb = s.as_bytes();
                let ncaps = re.captures_len();
                if ncaps == 1 {
                    let m = re.is_match(sb);
                    if m {
                        last_captures.clear();
                    }
                    Some(m)
                } else {
                    let re_ptr = re as *const regex::bytes::Regex as usize;
                    let locs_entry = match &mut *bytes_capture_locs {
                        Some((p, locs)) if *p == re_ptr => locs,
                        slot => {
                            *slot = Some((re_ptr, re.capture_locations()));
                            &mut slot.as_mut().unwrap().1
                        }
                    };
                    let m = re.captures_read(locs_entry, sb).is_some();
                    if m {
                        let nc = ncaps - 1;
                        last_captures.set_len(nc);
                        for i in 0..nc {
                            last_captures.set(i, locs_entry.get(i + 1).map(|(cs, ce)| &s[cs..ce]));
                        }
                    }
                    Some(m)
                }
            } else {
                None
            }
        }
        RegexBackend::Fast(re) if !rx.flags.global => {
            let tv = regs[target as usize];
            let mut sstr_buf = [0u8; 8];
            let s_opt = if let Some((b, l)) = tv.as_small_str() {
                sstr_buf[..l].copy_from_slice(&b[..l]);
                Some(unsafe { std::str::from_utf8_unchecked(&sstr_buf[..l]) })
            } else if let Some(id) = tv.as_heap() {
                match heap.get(id) {
                    Some(HeapObj::Str(s)) => Some(s.as_str()),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(s) = s_opt {
                let ncaps = re.captures_len();
                if ncaps == 1 {
                    let m = re.is_match(s);
                    if m {
                        last_captures.clear();
                    }
                    Some(m)
                } else {
                    let mut locs_ref = rx.capture_locs.borrow_mut();
                    let locs = locs_ref.get_or_insert_with(|| re.capture_locations());
                    let m = re.captures_read(locs, s).is_some();
                    if m {
                        let nc = ncaps - 1;
                        last_captures.set_len(nc);
                        for i in 0..nc {
                            last_captures.set(i, locs.get(i + 1).map(|(cs, ce)| &s[cs..ce]));
                        }
                    }
                    Some(m)
                }
            } else {
                None
            }
        }
        _ => {
            let tv = regs[target as usize];
            let mut sstr_buf = [0u8; 8];
            let s_opt = if let Some((b, l)) = tv.as_small_str() {
                sstr_buf[..l].copy_from_slice(&b[..l]);
                Some(unsafe { std::str::from_utf8_unchecked(&sstr_buf[..l]) })
            } else if let Some(id) = tv.as_heap() {
                match heap.get(id) {
                    Some(HeapObj::Str(s)) => Some(s.as_str()),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(s) = s_opt {
                if let Some(m) = rx.find_from(s, 0) {
                    let nc = m.captures.len();
                    if nc > 0 {
                        last_captures.set_len(nc);
                        for (i, c) in m.captures.iter().enumerate() {
                            last_captures.set(i, c.map(|(cs, ce)| &s[cs..ce]));
                        }
                    } else {
                        last_captures.clear();
                    }
                    Some(true)
                } else {
                    Some(false)
                }
            } else {
                None
            }
        }
    };
    matched_opt.map(|m| Value::from_bool(m ^ negated))
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn fast_subst_regex_op(
    rx: &CompiledRegex,
    regs: &mut [Value],
    heap: &mut Heap,
    last_captures: &mut CaptureBuf,
    dst: Reg,
    target_out: Reg,
    target: Reg,
    repl_reg: Reg,
    negated: bool,
    non_destructive: bool,
) -> bool {
    if rx.capture_names.iter().any(|n| n.is_some()) {
        return false;
    }
    let tv_in = regs[target as usize];
    let rv_in = regs[repl_reg as usize];
    let mut tbuf = [0u8; 8];
    let text_opt: Option<&str> = if let Some((b, l)) = tv_in.as_small_str() {
        tbuf[..l].copy_from_slice(&b[..l]);
        Some(unsafe { std::str::from_utf8_unchecked(&tbuf[..l]) })
    } else if let Some(id) = tv_in.as_heap() {
        match heap.get(id) {
            Some(HeapObj::Str(s)) => Some(s.as_str()),
            _ => None,
        }
    } else {
        None
    };
    let mut rbuf = [0u8; 8];
    let repl_opt: Option<&str> = if let Some((b, l)) = rv_in.as_small_str() {
        rbuf[..l].copy_from_slice(&b[..l]);
        Some(unsafe { std::str::from_utf8_unchecked(&rbuf[..l]) })
    } else if let Some(id) = rv_in.as_heap() {
        match heap.get(id) {
            Some(HeapObj::Str(s)) => Some(s.as_str()),
            _ => None,
        }
    } else {
        None
    };
    let (Some(text_ref), Some(repl_ref)) = (text_opt, repl_opt) else {
        return false;
    };
    let (new_text_opt, count, _) =
        exec_subst_pure(rx, text_ref, repl_ref, false, last_captures);
    let tv = if let Some(new_text) = new_text_opt {
        let v = if new_text.len() <= 6 {
            heap.alloc_str_val(&new_text)
        } else {
            heap.alloc_str(new_text)
        };
        let slot = &mut regs[target_out as usize];
        let old = *slot;
        *slot = v;
        if old.is_heap() {
            heap.release(old);
        }
        v
    } else {
        if target_out != target {
            if tv_in.is_heap() {
                heap.retain(tv_in);
            }
            let slot = &mut regs[target_out as usize];
            let old = *slot;
            *slot = tv_in;
            if old.is_heap() {
                heap.release(old);
            }
        }
        tv_in
    };
    if non_destructive {
        if dst != target_out {
            if tv.is_heap() {
                heap.retain(tv);
            }
            let slot = &mut regs[dst as usize];
            let old = *slot;
            *slot = tv;
            if old.is_heap() {
                heap.release(old);
            }
        }
    } else {
        let hit = if negated { count == 0 } else { count > 0 };
        let rv = if !hit {
            Value::from_small_str("").unwrap()
        } else {
            Value::from_i48_unchecked(count as i64)
        };
        let slot = &mut regs[dst as usize];
        let old = *slot;
        *slot = rv;
        if old.is_heap() {
            heap.release(old);
        }
    }
    true
}
