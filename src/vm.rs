use std::io::Write;
use std::process::Command;
use std::rc::Rc;

use rustc_hash::FxHashMap;

use crate::ast::CaseMode;
use crate::builtins;
use crate::bytecode::{CompiledSub, Context, GlobalSigil, LeafOp, Op, Reg};
use crate::compiler::{BuiltinId, Compiler};
use crate::gc::{GcId, GlobObj, Heap, HeapObj, IoInner, IoObj, PerlHash};
use crate::intern::{Interner, SymId};
use crate::jit::{try_compile_for_loop, CompiledLoop};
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

pub type VmResult<T> = Result<T, String>;
pub type NativeFn = fn(&mut Vm, Vec<Value>, Context) -> VmResult<Value>;

#[derive(Clone)]
pub enum SubEntry {
    Perl(u32),       // index into vm.subs
    Native(NativeFn),
    Constant(Value),
}

#[derive(Clone)]
struct CachedMethod {
    epoch: u64,
    entry: SubEntry,
    is_autoload: bool,
    owner_pkg: SymId,
}

enum LocalUndo {
    GlobalScalar { pkg: SymId, name: SymId, old: Value },
    HashElem { id: GcId, key: String, old: Option<Value> },
    ArrayElem { id: GcId, idx: usize, old: Option<Value> },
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
    package: SymId,
    return_to_host: bool,
}

struct TryFrame {
    frame_depth: usize,
    catch_ip: usize,
    dst_reg: Reg,
    local_undo_mark: usize,
}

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
    let mut buf = std::mem::MaybeUninit::<[u8; 64]>::uninit();
    let ptr = buf.as_mut_ptr() as *mut u8;
    let slice = unsafe { std::slice::from_raw_parts_mut(ptr, 64) };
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
fn compile_and_cache_jit_loop<'a>(
    jit_loops: &'a mut FxHashMap<(usize, usize), Option<CompiledLoop>>,
    fid: usize,
    back_ip: usize,
    ops: &[Op],
    loop_target: usize,
) -> &'a Option<CompiledLoop> {
    let compiled = try_compile_for_loop(ops, loop_target, back_ip);
    jit_loops.entry((fid, back_ip)).insert_entry(compiled).into_mut()
}

pub struct Vm {
    pub heap: Heap,
    pub interner: Interner,
    pub subs: Vec<CompiledSub>,
    stashes: FxHashMap<(SymId, SymId), GcId>,
    irs_cell: GcId,
    underscore_cell: GcId,
    lineno_cell: GcId,
    scalar_ic4: [(SymId, SymId, GcId); 4],
    scalar_ic4_next: usize,
    container_ic4: [(GlobalSigil, SymId, SymId, GcId); 4],
    container_ic4_next: usize,
    native_entries: Vec<SubEntry>,
    method_ic: FxHashMap<(SymId, SymId), CachedMethod>,
    method_ic16: [(SymId, SymId, u32); 16],
    method_ic16_epoch: u64,
    isa_epoch: u64,
    disable_jit: bool,
    inc_loaded: FxHashMap<String, Value>,
    pub regex_cache: RegexCache,
    pub regs: Vec<Value>,
    arg_stack: Vec<Value>,
    jit_loops: FxHashMap<(usize, usize), Option<CompiledLoop>>,
    uses_match_vars: bool,
    env_loaded: bool,
    frames: Vec<CallFrame>,
    try_stack: Vec<TryFrame>,
    local_undo: Vec<LocalUndo>,
    pub list_buf: Vec<Value>,
    pub list_written: bool,
    case_buf: Vec<(Option<CaseMode>, String)>,
    pub each_iters: FxHashMap<u32, usize>,
    last_captures: Vec<Option<String>>,
    last_prematch: String,
    last_postmatch: String,
    last_match: String,
    pub last_match_pos: usize,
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
    in_destroy: bool,
    argv_io: Option<GcId>,
    argv_files: Vec<String>,
    argv_idx: usize,
    pub inplace_ext: Option<String>,
    current_inplace_out: Option<GcId>,
    current_pkg: SymId,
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
            stashes: FxHashMap::default(),
            irs_cell: GcId(0),
            underscore_cell: GcId(0),
            lineno_cell: GcId(0),
            scalar_ic4: [(SymId::EMPTY, SymId::EMPTY, GcId(0)); 4],
            scalar_ic4_next: 0,
            container_ic4: [(GlobalSigil::Array, SymId::EMPTY, SymId::EMPTY, GcId(0)); 4],
            container_ic4_next: 0,
            native_entries: Vec::new(),
            method_ic: FxHashMap::default(),
            method_ic16: [(SymId::EMPTY, SymId::EMPTY, u32::MAX); 16],
            method_ic16_epoch: 0,
            isa_epoch: 1,
            disable_jit: std::env::var_os("PERLRS_NO_JIT").is_some(),
            inc_loaded: FxHashMap::default(),
            regex_cache: RegexCache::default(),
            regs: Vec::with_capacity(256),
            arg_stack: Vec::with_capacity(128),
            jit_loops: FxHashMap::default(),
            uses_match_vars: false,
            env_loaded: false,
            frames: Vec::with_capacity(32),
            try_stack: Vec::new(),
            local_undo: Vec::new(),
            list_buf: Vec::with_capacity(64),
            list_written: false,
            case_buf: Vec::new(),
            each_iters: FxHashMap::default(),
            last_captures: Vec::new(),
            last_prematch: String::new(),
            last_postmatch: String::new(),
            last_match: String::new(),
            last_match_pos: 0,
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
            in_destroy: false,
            argv_io: None,
            argv_files: Vec::new(),
            argv_idx: 0,
            inplace_ext: None,
            current_inplace_out: None,
            current_pkg: SymId::MAIN,
        };
        vm.init_globals();
        vm
    }

    fn init_globals(&mut self) {
        // Default punctuation globals + cached cells for zero-stash-lookup hot paths
        let irs = self.heap.alloc_str_slice("\n");
        self.set_global_scalar(SymId::MAIN, SymId::IRS, irs);
        self.heap.release(irs);
        self.irs_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::IRS);
        self.underscore_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::UNDERSCORE);
        self.lineno_cell = self.ensure_global_scalar_cell(SymId::MAIN, SymId::INPUT_LINE_NO);

        let ls = self.heap.alloc_str_slice(" ");
        self.set_global_scalar(SymId::MAIN, SymId::LIST_SEP, ls);
        self.heap.release(ls);

        let os = self.heap.alloc_str_slice(std::env::consts::OS);
        self.set_global_scalar(SymId::MAIN, SymId::OSNAME, os);
        self.heap.release(os);

        let ver = self.heap.alloc_str_slice("5.034001");
        self.set_global_scalar(SymId::MAIN, SymId::PERL_VER, ver);
        self.heap.release(ver);

        if let Ok(exe) = std::env::current_exe() {
            let exe_s = self.heap.alloc_str(exe.to_string_lossy().into_owned());
            self.set_global_scalar(SymId::MAIN, SymId::EXEC_NAME, exe_s);
            self.heap.release(exe_s);
        }

        let pid = Value::from_i48_unchecked(crate::platform::process_id());
        self.set_global_scalar(SymId::MAIN, SymId::PID, pid);

        let empty_err = self.heap.alloc_str(String::new());
        self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, empty_err);
        self.heap.release(empty_err);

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

        // %ENV is populated lazily on first access in `get_global_hash`.

        // Pre-seed @INC with "."
        let inc_id = self.get_global_array(SymId::MAIN, SymId::INC);
        let dot = self.heap.alloc_str_slice(".");
        if let Some(HeapObj::Array(arr)) = self.heap.get_mut(inc_id) {
            arr.push(dot);
        }

        // UNIVERSAL::isa and UNIVERSAL::can
        self.register_native_sub(SymId::UNIVERSAL, SymId::ISA_METHOD, universal_isa);
        self.register_native_sub(SymId::UNIVERSAL, SymId::CAN, universal_can);

        // Built-in utf8:: and re:: helpers (always available in classic Perl 5 without `use`)
        let _ = crate::stdlib::load_module(self, "utf8", false, None, SymId::MAIN);
        let _ = crate::stdlib::load_module(self, "re", false, None, SymId::MAIN);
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

    pub fn run_source(&mut self, source: &str, file_name: &str) -> VmResult<Value> {
        let res = self.run_source_in_file(source, file_name, SymId::MAIN);
        // Drain leftover list_buf entries before pre-END cycle sweep so no dead refs linger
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
        for eid in ends.into_iter().rev() {
            let _ = self.exec_func(eid, Vec::new(), Vec::new(), Context::Void);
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
        // Flush stdout
        if self.capture_stdout.is_none() {
            let _ = std::io::stdout().flush();
        }
        res
    }

    pub fn run_source_in_file(&mut self, source: &str, file_name: &str, pkg: SymId) -> VmResult<Value> {
        let prog = Parser::parse_source(source)?;
        let compiler = Compiler::new(&mut self.interner, file_name);
        let compiled = compiler.compile_program(&prog, pkg)?;

        let offset = self.subs.len() as u32;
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

        // Run BEGIN blocks in FIFO order
        for bid in compiled.begin_ids {
            self.exec_func(bid + offset, Vec::new(), Vec::new(), Context::Void)?;
        }

        let res = self.exec_func(compiled.main_id + offset, Vec::new(), Vec::new(), Context::Scalar);
        if let Err(ref e) = res {
            if e.starts_with("\x00EXIT:") {
                return Ok(Value::from_i48_unchecked(self.requested_exit.unwrap_or(0) as i64));
            }
        }
        res
    }

    pub fn compile_eval_str(&mut self, code: &str, pkg: SymId) -> VmResult<u32> {
        let prog = Parser::parse_source(code)?;
        let compiler = Compiler::new(&mut self.interner, "(eval)");
        let compiled = compiler.compile_eval_program(&prog, pkg)?;
        let offset = self.subs.len() as u32;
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
        for (spkg, sname, fid) in compiled.named_subs {
            self.set_perl_sub(spkg, sname, fid + offset);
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
                return aid;
            }
        }
        let aid = self.heap.alloc(HeapObj::Array(Vec::new()));
        if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
            g.array = Some(aid);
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
        let line = sub.lines.get(f.ip.saturating_sub(1)).copied().unwrap_or(0);
        Some((
            self.interner.resolve(f.package).to_owned(),
            self.interner.resolve(sub.file).to_owned(),
            line,
        ))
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
        if let Some(fh_v) = fh {
            if let Some(io_id) = self.resolve_io_id(fh_v) {
                let is_stdout = self.get_std_io(SymId::STDOUT) == Some(io_id);
                if is_stdout {
                    if let Some(ref mut buf) = self.capture_stdout {
                        if let Some(limit) = self.max_output_bytes {
                            if buf.len().saturating_add(data.len()) > limit {
                                return Err("Output limit exceeded (2 MB)\n".to_owned());
                            }
                        }
                        buf.extend_from_slice(data);
                        return Ok(());
                    }
                }
                let is_stderr = self.get_std_io(SymId::STDERR) == Some(io_id);
                if is_stderr {
                    if self.capture_stderr.is_some() {
                        return self.write_stderr(data);
                    }
                }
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
        if let Some(sel) = self.selected_fh {
            if self.get_std_io(SymId::STDERR) == Some(sel) && self.capture_stderr.is_some() {
                return self.write_stderr(data);
            }
            if self.get_std_io(SymId::STDOUT) != Some(sel) {
                let sync = if let Some(HeapObj::Io(io)) = self.heap.get_mut(sel) {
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

    fn resolve_mro(&self, pkg: SymId) -> Vec<SymId> {
        let mut order = Vec::new();
        let mut visited = rustc_hash::FxHashSet::default();
        self.dfs_mro(pkg, &mut order, &mut visited);
        if visited.insert(SymId::UNIVERSAL) {
            order.push(SymId::UNIVERSAL);
        }
        order
    }

    fn dfs_mro(&self, pkg: SymId, order: &mut Vec<SymId>, visited: &mut rustc_hash::FxHashSet<SymId>) {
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
        if !skip_self {
            if self.method_ic16_epoch == self.isa_epoch {
                let slot = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
                let (cp, cm, cfid) = self.method_ic16[slot];
                if cp == pkg && cm == method && cfid != u32::MAX {
                    return Some((SubEntry::Perl(cfid), false, pkg));
                }
            }
            if let Some(cached) = self.method_ic.get(&(pkg, method)) {
                if cached.epoch == self.isa_epoch {
                    let res = (cached.entry.clone(), cached.is_autoload, cached.owner_pkg);
                    if let SubEntry::Perl(fid) = res.0 {
                        self.record_method_ic16(pkg, method, fid);
                    }
                    return Some(res);
                }
            }
        }

        let mro = self.resolve_mro(pkg);
        let start = if skip_self { 1 } else { 0 };
        for &cls in &mro[start.min(mro.len())..] {
            if let Some(code_val) = self.find_sub_in_pkg(cls, method) {
                let entry = self.sub_entry_from_value(code_val)?;
                if !skip_self {
                    self.method_ic.insert(
                        (pkg, method),
                        CachedMethod {
                            epoch: self.isa_epoch,
                            entry: entry.clone(),
                            is_autoload: false,
                            owner_pkg: cls,
                        },
                    );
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
        if let Some(HeapObj::Closure { func_id, .. }) = self.heap.get(id) {
            if (*func_id & 0x8000_0000) != 0 {
                let idx = (*func_id & 0x7FFF_FFFF) as usize;
                return self.native_entries.get(idx).cloned();
            }
            return Some(SubEntry::Perl(*func_id));
        }
        None
    }

    // =========================================================================
    // Calling & Deterministic DESTROY Draining
    // =========================================================================

    pub fn call_named_sub(&mut self, pkg: SymId, name: SymId, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
        if let Some(code_val) = self.find_sub_in_pkg(pkg, name) {
            return self.call_value(code_val, args, ctx);
        }
        if let Some(code_val) = self.find_sub_in_pkg(SymId::MAIN, name) {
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
                Some(SubEntry::Native(f)) => f(self, args.clone(), ctx),
                Some(SubEntry::Constant(v)) => {
                    self.heap.retain(v);
                    Ok(v)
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
        if self.in_destroy || self.heap.pending_destroys.is_empty() {
            return;
        }
        self.in_destroy = true;
        // Drain FIFO: `pop_scope` already pushes locals in LIFO (reverse declaration) order,
        // so FIFO draining preserves exact Perl 5 LIFO destruction order (`$b` before `$a`).
        while !self.heap.pending_destroys.is_empty() {
            let batch = std::mem::take(&mut self.heap.pending_destroys);
            for pending in batch {
                if let Some(pkg) = self.heap.blessed(pending.id) {
                    if let Some((entry, _, _)) = self.lookup_method(pkg, SymId::DESTROY, false) {
                        let obj_ref = self.heap.alloc_ref(pending.id);
                        match entry {
                            SubEntry::Perl(fid) => {
                                let _ = self.exec_func(fid, vec![obj_ref], Vec::new(), Context::Void);
                            }
                            SubEntry::Native(f) => {
                                let _ = f(self, vec![obj_ref], Context::Void);
                                self.heap.release(obj_ref);
                            }
                            SubEntry::Constant(_) => {
                                self.heap.release(obj_ref);
                            }
                        }
                    }
                }
                self.heap.finish_destroy(pending);
            }
        }
        self.in_destroy = false;
    }

    fn push_frame(
        &mut self,
        func_id: u32,
        args: Vec<Value>,
        upvalues: Vec<GcId>,
        dst_reg: Option<Reg>,
        ctx: Context,
        return_to_host: bool,
    ) {
        let base_reg = self.regs.len();
        let num_regs = self.subs[func_id as usize].num_regs as usize;
        self.regs.resize(base_reg + num_regs.max(1), Value::UNDEF);
        let arg_base = self.arg_stack.len();
        let arg_len = args.len();
        // Takes ownership of `args` and `upvalues` directly into `arg_stack` (zero HeapObj::Array alloc!).
        self.arg_stack.extend(args);
        let pkg = self.subs[func_id as usize].package;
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
            package: pkg,
            return_to_host,
        });
    }

    fn push_frame_from_list_buf(
        &mut self,
        func_id: u32,
        inv_opt: Option<Value>,
        dst_reg: Option<Reg>,
        ctx: Context,
    ) {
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
        let pkg = self.subs[func_id as usize].package;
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
            upvalues: Vec::new(),
            local_undo_mark: self.local_undo.len(),
            package: pkg,
            return_to_host: false,
        });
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
    fn record_method_ic16(&mut self, pkg: SymId, method: SymId, fid: u32) {
        if self.method_ic16_epoch != self.isa_epoch {
            self.method_ic16 = [(SymId::EMPTY, SymId::EMPTY, u32::MAX); 16];
            self.method_ic16_epoch = self.isa_epoch;
        }
        let slot = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
        self.method_ic16[slot] = (pkg, method, fid);
    }

    fn pop_frame(&mut self) -> CallFrame {
        let f = self.frames.pop().unwrap();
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
                    self.heap.release_id(id);
                }
                LocalUndo::ArrayElem { id, idx, old } => {
                    if let Some(HeapObj::Array(arr)) = self.heap.get_mut(id) {
                        if idx < arr.len() {
                            let prev = arr[idx];
                            arr[idx] = old.unwrap_or(Value::UNDEF);
                            self.heap.release(prev);
                        } else if let Some(ov) = old {
                            self.heap.release(ov);
                        }
                    } else if let Some(ov) = old {
                        self.heap.release(ov);
                    }
                    self.heap.release_id(id);
                }
            }
        }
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
        self.push_frame(func_id, args, upvalues, None, ctx, true);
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
            let fidx = self.frames.len() - 1;
            let fid = self.frames[fidx].func_id as usize;
            let mut ip = self.frames[fidx].ip;
            let base = self.frames[fidx].base_reg;

            // Tight register-cached dispatch for pure arithmetic / branch / constant / hot ops.
            // Borrow disjoint fields of `self` so `ops`, `const_vals`, `regs`, `arg_stack` stay in CPU registers!
            let mut arg_base_out = self.frames[fidx].arg_base;
            let mut arg_len_out = self.frames[fidx].arg_len;
            let op = {
                let subs = &self.subs;
                let sub = &subs[fid];
                let ops = &sub.ops;
                let const_vals = &sub.const_vals;
                let const_str_vals = &sub.const_str_vals;
                let const_strs = &sub.const_strs;
                let regexes = &sub.regexes;
                let vm_uses_match_vars = self.uses_match_vars;
                let regs = &mut self.regs[base..];
                let heap = &mut self.heap;
                let jit_loops = &mut self.jit_loops;
                let arg_stack = &mut self.arg_stack;
                let arg_base = &mut arg_base_out;
                let arg_len = &mut arg_len_out;
                let has_args_arr = self.frames[fidx].args_id.is_some();
                let list_buf = &mut self.list_buf;
                let last_captures = &mut self.last_captures;
                let irs_cell = self.irs_cell;
                let underscore_cell = self.underscore_cell;
                let lineno_cell = self.lineno_cell;
                let argv_io_opt = self.argv_io;
                let mut last_non_jit_back_ip: usize = usize::MAX;
                let nl_val = Value::from_small_str("\n").unwrap();
                let scalar_ic4 = self.scalar_ic4;
                let container_ic4 = self.container_ic4;
                let cur_pkg = self.frames[fidx].package;
                let method_ic16 = self.method_ic16;
                let method_ic16_epoch = self.method_ic16_epoch;
                let disable_jit = self.disable_jit;
                let isa_epoch = self.isa_epoch;
                let ops_len = ops.len();
                loop {
                    if ip >= ops_len {
                        break None;
                    }
                    let cur_op = unsafe { *ops.get_unchecked(ip) };
                    ip += 1;
                    match cur_op {
                        Op::LoadConst { dst, idx } => {
                            let v = const_vals[idx as usize];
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
                            }
                        }
                        Op::LoadStr { dst, idx } => {
                            let v = const_str_vals[idx as usize];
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
                        Op::NewHashFromList { dst } => {
                            let len = list_buf.len();
                            if len <= 8 && (len % 2 == 0) {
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
                                    let id = heap.alloc(HeapObj::Hash(PerlHash::Small { entries, len: elen }));
                                    let slot = &mut regs[dst as usize];
                                    let old_dst = *slot;
                                    *slot = Value::from_heap(id);
                                    if old_dst.is_heap() {
                                        heap.release(old_dst);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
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
                            let cv = regs[cell as usize];
                            let val = if let Some(cid) = cv.as_heap() {
                                heap.cell_get(cid)
                            } else {
                                cv
                            };
                            if val.is_heap() {
                                heap.retain(val);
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
                                match last_captures.get((idx - 1) as usize) {
                                    Some(Some(s)) => {
                                        if let Some(sv) = Value::from_small_str(s) {
                                            sv
                                        } else {
                                            heap.alloc_str_val(s)
                                        }
                                    }
                                    _ => Value::UNDEF,
                                }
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
                            let tv = regs[target as usize];
                            let kv = regs[key as usize];
                            let rv_opt = if let Some(id) = tv.as_heap() {
                                if kv.is_small_str() {
                                    if let Some(tid) = heap.resolve_hash_id(id) {
                                        if let Some(HeapObj::Hash(m)) = heap.get(tid) {
                                            Some(m.get_by_val(kv, "").unwrap_or(Value::UNDEF))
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
                        Op::IndexSet { target, key, val, is_hash: false } => {
                            let tv = regs[target as usize];
                            let kv = regs[key as usize];
                            if let (Some(tid), Some(idx)) = (tv.as_ref_target(heap).or_else(|| tv.as_heap()), kv.as_inline_int()) {
                                if idx >= 0 && (idx as usize) < 4096 {
                                    let u = idx as usize;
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
                            let tv = regs[target as usize];
                            if let Some(tid) = tv.as_ref_target(heap).or_else(|| tv.as_heap()) {
                                let u = idx as usize;
                                if let Some(HeapObj::Array(arr)) = heap.get_mut(tid) {
                                    let vv = regs[val as usize];
                                    let old = if u < arr.len() {
                                        let prev = arr[u];
                                        arr[u] = vv;
                                        prev
                                    } else if u == arr.len() {
                                        arr.push(vv);
                                        Value::UNDEF
                                    } else {
                                        arr.resize(u + 1, Value::UNDEF);
                                        arr[u] = vv;
                                        Value::UNDEF
                                    };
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
                            let kv = const_str_vals[key_idx as usize];
                            let tv = regs[target as usize];
                            let vv = regs[val as usize];
                            if kv.is_small_str() {
                                if let Some(tid) = tv.as_heap().and_then(|id| heap.resolve_hash_id(id)) {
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
                            let tv = regs[target as usize];
                            if let Some(tid) = tv.as_ref_target(heap).or_else(|| tv.as_heap()) {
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
                            break Some(cur_op);
                        }
                        Op::IndexGet { dst, target, key, is_hash: false } => {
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
                            let kv = regs[key as usize];
                            let tv = regs[target as usize];
                            let vv = regs[val as usize];
                            if let Some(id) = tv.as_heap() {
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
                            if ctx != Context::List && method_ic16_epoch == isa_epoch {
                                let inv = regs[invocant as usize];
                                if let Some(tid) = inv.as_ref_target(heap) {
                                    if let Some(pkg) = heap.blessed(tid) {
                                        let slot_idx = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
                                        let (cp, cm, hit_fid) = method_ic16[slot_idx];
                                        if cp == pkg && cm == method && hit_fid != u32::MAX {
                                            let leaf_opt = subs[hit_fid as usize].leaf_method.or_else(|| {
                                                let (fwd_m, pass_arg1) = subs[hit_fid as usize].forward_method?;
                                                let args_ok = if pass_arg1 { list_buf.len() == 1 } else { list_buf.is_empty() };
                                                if args_ok {
                                                    let fs = ((pkg.0.wrapping_mul(31) ^ fwd_m.0) & 15) as usize;
                                                    let (fp, fm, ffid) = method_ic16[fs];
                                                    if fp == pkg && fm == fwd_m && ffid != u32::MAX {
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
                                                                    LeafOp::HashInc { key, delta, .. } => (key, delta as i64),
                                                                    LeafOp::HashAddArg { key } => {
                                                                        let Some(arg_d) = arg0_int else {
                                                                            all_ok = false;
                                                                            break;
                                                                        };
                                                                        (key, arg_d)
                                                                    }
                                                                    LeafOp::HashGet { .. } => continue,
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
                                                                    LeafOp::HashGet { key } => {
                                                                        out_v = m.get_by_val(key, "").unwrap_or(Value::UNDEF);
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
                                    }
                                }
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
                                                let compiled_ref = match jit_loops.get(&(fid, back_ip)) {
                                                    Some(cached) => cached,
                                                    None => compile_and_cache_jit_loop(
                                                        jit_loops,
                                                        fid,
                                                        back_ip,
                                                        ops,
                                                        loop_target as usize,
                                                    ),
                                                };
                                                if let Some(ref jit) = *compiled_ref {
                                                    jit.run(regs, const_vals, heap)
                                                } else {
                                                    false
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
                                                                let mut overflow = false;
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
                                                                                    overflow = true;
                                                                                    break;
                                                                                }
                                                                                acc_i = na;
                                                                                c += 1;
                                                                            }
                                                                            if overflow {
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
                                                                            overflow = true;
                                                                            break;
                                                                        }
                                                                        acc = na;
                                                                        let nc = cur + step_i;
                                                                        if !(INT48_MIN..=INT48_MAX).contains(&nc) {
                                                                            cur = nc;
                                                                            overflow = true;
                                                                            break;
                                                                        }
                                                                        cur = nc;
                                                                        let still = if step_i >= 0 {
                                                                            if inclusive { cur <= il } else { cur < il }
                                                                        } else if inclusive {
                                                                            cur >= il
                                                                        } else {
                                                                            cur > il
                                                                        };
                                                                        if !still {
                                                                            break;
                                                                        }
                                                                    }
                                                                }
                                                                regs[ad as usize] = Value::from_i48_unchecked(acc);
                                                                regs[idx as usize] = Value::from_i48_unchecked(cur);
                                                                if overflow {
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
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Jump { target } => {
                            ip = target as usize;
                        }
                        Op::IsDefined { dst, src } => {
                            let d = regs[src as usize].is_defined(heap);
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = if d { Value::ONE } else { Value::FALSE };
                            if old.is_heap() {
                                heap.release(old);
                            }
                        }
                        Op::JumpIfDefined { cond, target } => {
                            if regs[cond as usize].is_defined(heap) {
                                ip = target as usize;
                            }
                        }
                        Op::JumpIfFalse { cond, target } => {
                            let v = regs[cond as usize];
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
                            let kv = const_str_vals[key_idx as usize];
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
                            let k1 = const_str_vals[k1_idx as usize];
                            let k2 = const_str_vals[k2_idx as usize];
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
                            for e in &container_ic4 {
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
                                            if let Some(idx) = const_vals[cidx as usize].as_inline_int() {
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
                            let pair = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                Some((ia, ib))
                            } else if let (Some(ia), Some(ib)) = (fast_val_as_i48(va, heap), fast_val_as_i48(vb, heap)) {
                                Some((ia, ib))
                            } else {
                                None
                            };
                            if let Some((ia, ib)) = pair {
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
                            }
                            continue;
                        }
                        Op::LoadGlobal { dst, sigil: GlobalSigil::Scalar, pkg, name } => {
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
                            if pkg == SymId::MAIN && name == SymId::UNDERSCORE {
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
                            if !v.is_heap() {
                                let old_inner = if let Some(HeapObj::ScalarCell(ref mut inner)) = heap.get_mut(cid) {
                                    let o = *inner;
                                    *inner = v;
                                    o
                                } else {
                                    Value::UNDEF
                                };
                                if old_inner.is_heap() { heap.release(old_inner); }
                            } else {
                                heap.cell_set(cid, v);
                            }
                            continue;
                        }
                        Op::Readline { dst, fh_reg: u16::MAX, ctx } if ctx != Context::List => {
                            if let Some(io_id) = argv_io_opt {
                                if heap.cell_get(irs_cell) == nl_val {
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
                                    // General `-n -a` Readline + Split fusion: single pass over `io.raw_buf` into `$_` & `@F`!
                                    if let Some(r_def) = while_tail_def_reg {
                                        if ip + 5 < ops_len {
                                            if let (
                                                Op::GetGlobalContainer { dst: r_arr, sigil: GlobalSigil::Array, pkg: arr_pkg, name: arr_name },
                                                Op::LoadGlobal { dst: r_sr, sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: SymId::UNDERSCORE },
                                                Op::SplitSpaceToArray { dst_arr: sa, src_str: ss },
                                            ) = (ops[ip + 3], ops[ip + 4], ops[ip + 5])
                                            {
                                                let arr_id_opt = container_ic4.iter().find_map(|e| {
                                                    if e.0 == GlobalSigil::Array && e.1 == arr_pkg && e.2 == arr_name {
                                                        Some(e.3)
                                                    } else {
                                                        None
                                                    }
                                                });
                                                if sa == r_arr && ss == r_sr && arr_id_opt.is_some()
                                                {
                                                    let arr_id = arr_id_opt.unwrap();
                                                    let mut raw_slice: Option<(usize, usize, bool, u64)> = None;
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
                                                                if nl_rel + 1 <= 512 {
                                                                    let s = io.raw_pos;
                                                                    let e = s + nl_rel + 1;
                                                                    let ok_ascii = io.raw_is_ascii || avail[..nl_rel + 1].is_ascii();
                                                                    if ok_ascii {
                                                                        io.raw_pos = e;
                                                                        io.lineno += 1;
                                                                        raw_slice = Some((s, e, true, io.lineno));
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
                                                        let Op::JumpIfFalse { target, .. } = ops[ip + 2] else { break Some(cur_op); };
                                                        ip = target as usize;
                                                        continue;
                                                    }
                                                    if let Some((ls, le, _is_ascii, lineno)) = raw_slice {
                                                        let mut stack = std::mem::MaybeUninit::<[u8; 512]>::uninit();
                                                        let line_len = le - ls;
                                                        if line_len <= 512 {
                                                            let stack_ptr = stack.as_mut_ptr() as *mut u8;
                                                            if let Some(HeapObj::Io(io)) = heap.get(io_id) {
                                                                unsafe {
                                                                    std::ptr::copy_nonoverlapping(
                                                                        io.raw_buf.as_ptr().add(ls),
                                                                        stack_ptr,
                                                                        line_len,
                                                                    );
                                                                }
                                                            }
                                                            let bytes = unsafe { std::slice::from_raw_parts(stack_ptr, line_len) };
                                                            let line_str = unsafe { std::str::from_utf8_unchecked(bytes) };
                                                            // Reuse existing `dst` String buffer when uniquely owned by dst (+ $_)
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
                                                                let v = heap.alloc_str_val(line_str);
                                                                let slot = &mut regs[dst as usize];
                                                                let old = *slot;
                                                                *slot = v;
                                                                if old.is_heap() { heap.release(old); }
                                                                heap.cell_set(underscore_cell, v);
                                                            }
                                                            if let Some(HeapObj::ScalarCell(ref mut lv)) = heap.get_mut(lineno_cell) {
                                                                let old_lv = *lv;
                                                                *lv = Value::from_i48_unchecked(lineno as i64);
                                                                if old_lv.is_heap() { heap.release(old_lv); }
                                                            }
                                                            // Populate @F directly from stack bytes in the same pass
                                                            let mut vec = if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
                                                                std::mem::take(a)
                                                            } else {
                                                                break Some(cur_op);
                                                            };
                                                            let prev_len = vec.len();
                                                            let mut i = 0usize;
                                                            let mut out_idx = 0usize;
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
                                                            if out_idx < prev_len {
                                                                for k in out_idx..prev_len {
                                                                    if vec[k].is_heap() { heap.release(vec[k]); }
                                                                }
                                                                vec.truncate(out_idx);
                                                            }
                                                            if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
                                                                *a = vec;
                                                            }
                                                            // Populate r_def and skip all 6 fused ops without bumping $_'s rc (preserves zero-alloc line reuse!).
                                                            let rd = &mut regs[r_def as usize];
                                                            let old_rd = *rd;
                                                            *rd = Value::ONE;
                                                            if old_rd.is_heap() { heap.release(old_rd); }
                                                            let rs = &mut regs[r_sr as usize];
                                                            let old_rs = *rs;
                                                            *rs = Value::UNDEF;
                                                            if old_rs.is_heap() { heap.release(old_rs); }
                                                            ip += 6;
                                                            continue;
                                                        }
                                                    }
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
                                            continue;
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
                                            let slot = &mut regs[dst as usize];
                                            let old = *slot;
                                            *slot = nv;
                                            if old.is_heap() {
                                                heap.release(old);
                                            }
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
                                                let ds = &mut regs[r_def as usize];
                                                let old_d = *ds;
                                                *ds = Value::ONE;
                                                if old_d.is_heap() { heap.release(old_d); }
                                                ip += 3;
                                            } else if next_is_store_underscore {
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
                                            continue;
                                        }
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::SplitSpaceToArray { dst_arr, src_str } => {
                            let arr_v = regs[dst_arr as usize];
                            let str_v = regs[src_str as usize];
                            if let Some(arr_id) = arr_v.as_heap() {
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
                                if ok {
                                    let mut vec = if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
                                        std::mem::take(a)
                                    } else {
                                        break Some(cur_op);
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
                                    continue;
                                }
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
                            if !has_args_arr {
                                let u = idx as usize;
                                let v = if u < *arg_len { arg_stack[*arg_base + u] } else { Value::UNDEF };
                                if v.is_heap() {
                                    heap.retain(v);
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
                            if !has_args_arr {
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
                            let kv = regs[key as usize];
                            let tv = regs[target as usize];
                            if let Some(id) = tv.as_heap() {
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
                            let tv = regs[target as usize];
                            let kv = regs[key as usize];
                            let rv = regs[rhs as usize];
                            if let (Some(id), Some(delta)) = (tv.as_heap(), fast_val_as_i48(rv, heap)) {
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
                                    if let Some((sb, sl)) = const_str_vals[str_idx as usize].as_small_str() {
                                        if let Some(kv) = fmt_prefix_num_sstr(&sb[..sl], ib as usize) {
                                            match heap.resolve_hash_mut(id) {
                                                Some(m) => m.try_inc_small_key(kv, delta as i64),
                                                None => Value::UNDEF,
                                            }
                                        } else {
                                            heap_hash_inc_affix_le15(heap, id, &sb[..sl], ib, false, delta as i64)
                                        }
                                    } else {
                                        let pb = const_strs[str_idx as usize].as_bytes();
                                        if pb.len() <= 15 {
                                            heap_hash_inc_affix_le15(heap, id, pb, ib, false, delta as i64)
                                        } else {
                                            heap_hash_inc_affix_gt15(heap, id, pb, ib, false, delta as i64)
                                        }
                                    }
                                } else {
                                    let pb = const_strs[str_idx as usize].as_bytes();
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
                                    const_strs[sep_idx as usize].as_bytes()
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
                            let sep = const_strs[sep_idx as usize].as_bytes();
                            if let (Some(arr_id), true) = (arr_v.as_heap(), !sep.is_empty()) {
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
                                if ok {
                                    let mut vec = if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
                                        std::mem::take(a)
                                    } else {
                                        break Some(cur_op);
                                    };
                                    let prev_len = vec.len();
                                    let bytes = unsafe { std::slice::from_raw_parts(sbuf_ptr, sl) };
                                    let mut start = 0usize;
                                    let mut out_idx = 0usize;
                                    let sep_len = sep.len();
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
                                    // Strip trailing empty fields per Perl 5 `split` with default limit=0
                                    let empty_v = Value::from_small_str("").unwrap();
                                    while out_idx > 0 && vec[out_idx - 1] == empty_v {
                                        out_idx -= 1;
                                    }
                                    if out_idx < prev_len {
                                        for ov in vec.drain(out_idx..) {
                                            if ov.is_heap() { heap.release(ov); }
                                        }
                                    }
                                    if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
                                        *a = vec;
                                    } else {
                                        for ov in vec {
                                            if ov.is_heap() { heap.release(ov); }
                                        }
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::MatchRegex { dst, target, rx_idx, negated, ctx }
                            if ctx != Context::List && !vm_uses_match_vars =>
                        {
                            if let Some(Some(rx)) = regexes.get(rx_idx as usize) {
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
                                                if last_captures.len() != 1 {
                                                    last_captures.resize(1, None);
                                                }
                                                match &mut last_captures[0] {
                                                    Some(buf) => {
                                                        buf.clear();
                                                        buf.push_str(&s[cs..ce]);
                                                    }
                                                    slot @ None => {
                                                        *slot = Some(s[cs..ce].to_owned());
                                                    }
                                                }
                                                Some(true)
                                            } else {
                                                Some(false)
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
                                                let m = re.find(s).and_then(|fm| re.captures_read_at(locs, s, fm.start())).is_some();
                                                if m {
                                                    let nc = ncaps - 1;
                                                    if last_captures.len() != nc {
                                                        last_captures.resize(nc, None);
                                                    }
                                                    for i in 0..nc {
                                                        if let Some((cs, ce)) = locs.get(i + 1) {
                                                            match &mut last_captures[i] {
                                                                Some(buf) => {
                                                                    buf.clear();
                                                                    buf.push_str(&s[cs..ce]);
                                                                }
                                                                slot @ None => {
                                                                    *slot = Some(s[cs..ce].to_owned());
                                                                }
                                                            }
                                                        } else {
                                                            last_captures[i] = None;
                                                        }
                                                    }
                                                }
                                                Some(m)
                                            }
                                        } else {
                                            None
                                        }
                                    }
                                    _ => None,
                                };
                                if let Some(m) = matched_opt {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_bool(m ^ negated);
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Concat { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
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
                            let mut stack_u = std::mem::MaybeUninit::<[u8; 64]>::uninit();
                            let stack = unsafe { std::slice::from_raw_parts_mut(stack_u.as_mut_ptr() as *mut u8, 64) };
                            if let Some(len_a) = write_val_fast(va, heap, stack) {
                                if let Some(len_b) = write_val_fast(vb, heap, &mut stack[len_a..]) {
                                    let total = len_a + len_b;
                                    let s = unsafe { std::str::from_utf8_unchecked(&stack[..total]) };
                                    if total > 6 && dst != b {
                                        if let Some(did) = regs[dst as usize].as_heap() {
                                            if heap.rc_of(did) == 1 {
                                                if let Some(HeapObj::Str(ref mut ds)) = heap.get_mut(did) {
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
                            let vb = regs[src as usize];
                            if let Some(ib) = vb.as_inline_int() {
                                if !is_suffix && ib >= 0 {
                                    if let Some((sb, sl)) = const_str_vals[str_idx as usize].as_small_str() {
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
                                let affix = const_strs[str_idx as usize].as_bytes();
                                if dst != src {
                                    if let Some(did) = regs[dst as usize].as_heap() {
                                        if heap.rc_of(did) == 1 {
                                            if let Some(HeapObj::Str(ref mut ds)) = heap.get_mut(did) {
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
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Chomp as u16 && ctx != Context::List && list_buf.len() <= 1 =>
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
                            let f = from as usize;
                            let tv = regs[dst as usize];
                            if let Some(id) = tv.as_heap() {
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
                            let tv = regs[dst as usize];
                            if let Some(id) = tv.as_heap() {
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
                        Op::ArrayPush { arr, val } => {
                            let av = regs[arr as usize];
                            let vv = regs[val as usize];
                            if let Some(tid) = av.as_ref_target(heap).or_else(|| av.as_heap()) {
                                if let Some(HeapObj::Array(a)) = heap.get_mut(tid) {
                                    a.push(vv);
                                    if vv.is_heap() {
                                        heap.retain(vv);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::ForeachIter { idx_reg, list_arr, item_dst, end_target } => {
                            if let Some(idx) = regs[idx_reg as usize].as_inline_int() {
                                if idx >= 0 {
                                    let av = regs[list_arr as usize];
                                    let item = if let Some(id) = av.as_heap() {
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
                            let pair = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) { Some((ia, ib)) } else { fast_val_as_i48(va, heap).zip(fast_val_as_i48(vb, heap)) };
                            if let Some((ia, ib)) = pair {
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
                            let pair = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) { Some((ia, ib)) } else { fast_val_as_i48(va, heap).zip(fast_val_as_i48(vb, heap)) };
                            if let Some((ia, ib)) = pair {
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
                            let pair = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) { Some((ia, ib)) } else { fast_val_as_i48(va, heap).zip(fast_val_as_i48(vb, heap)) };
                            if let Some((ia, ib)) = pair {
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
                            let pair = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) { Some((ia, ib)) } else { fast_val_as_i48(va, heap).zip(fast_val_as_i48(vb, heap)) };
                            if let Some((ia, ib)) = pair {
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
                            let pair = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) { Some((ia, ib)) } else { fast_val_as_i48(va, heap).zip(fast_val_as_i48(vb, heap)) };
                            if let Some((ia, ib)) = pair {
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
                            let pair = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) { Some((ia, ib)) } else { fast_val_as_i48(va, heap).zip(fast_val_as_i48(vb, heap)) };
                            if let Some((ia, ib)) = pair {
                                let slot = &mut regs[dst as usize]; let old = *slot;
                                *slot = if ia >= ib { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::BlessConst { dst, obj, pkg } => {
                            let ov = regs[obj as usize];
                            if let Some(tid) = ov.as_ref_target(heap) {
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
                            if let Some(cid) = regs[cell as usize].as_heap() {
                                let sv = regs[src as usize];
                                heap.cell_set(cid, sv);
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
                                        package: cur_pkg,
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
            self.frames[fidx].arg_base = arg_base_out;
            self.frames[fidx].arg_len = arg_len_out;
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
                        let target_depth = target_fi + 1;
                        while self.frames.len() > target_depth {
                            self.pop_frame();
                        }
                        while self.try_stack.last().map(|t| t.frame_depth > target_depth).unwrap_or(false) {
                            self.try_stack.pop();
                        }
                        self.frames[target_fi].ip = target_ip as usize;
                        continue;
                    }
                    let lbl_name = if label == SymId::EMPTY {
                        String::new()
                    } else {
                        format!(" \"{}\"", self.interner.resolve(label))
                    };
                    let kw = match kind { 0 => "last", 1 => "next", _ => "redo" };
                    return Err(format!("Label not found for \"{}\"{} at {} line {}.\n", kw, lbl_name, self.current_file(), self.current_line()));
                }
                Op::CallMethod { dst, invocant, method, super_call: false, ctx } => {
                    let inv = self.regs[base + invocant as usize];
                    if let Some(tid) = inv.as_ref_target(&self.heap) {
                        if let Some(pkg) = self.heap.blessed(tid) {
                            if self.method_ic16_epoch == self.isa_epoch {
                                let slot_idx = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
                                let (cp, cm, hit_fid) = self.method_ic16[slot_idx];
                                if cp == pkg && cm == method && hit_fid != u32::MAX {
                                    self.list_written = false;
                                    self.push_frame_from_list_buf(hit_fid, Some(inv), Some(dst), ctx);
                                    continue;
                                }
                            }
                        }
                    }
                }
                Op::Return { src, has_val, from_list } => {
                    let f = &self.frames[fidx];
                    if !f.return_to_host
                        && f.args_id.is_none()
                        && f.upvalues.is_empty()
                        && self.local_undo.len() == f.local_undo_mark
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
                        let popped = self.frames.pop().unwrap();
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
                        let s = &self.subs[fid].const_strs[idx as usize];
                        let v = if let Some(sv) = Value::from_small_str(s) {
                            sv
                        } else {
                            let owned = s.clone();
                            self.heap.alloc_str(owned)
                        };
                        self.set_reg_owned(base, dst, v);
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
                            self.heap.cell_get(cid)
                        } else {
                            Value::UNDEF
                        };
                        self.set_reg(base, dst, val);
                    }
                    Op::StoreCell { cell, src } => {
                        let cv = self.regs[base + cell as usize];
                        let sv = self.regs[base + src as usize];
                        if let Some(cid) = cv.as_heap() {
                            self.heap.cell_set(cid, sv);
                        }
                    }
                    Op::LoadUpval { dst, idx } => {
                        let v = if let Some(&uid) = self.frames[fidx].upvalues.get(idx as usize) {
                            match self.heap.get(uid) {
                                Some(HeapObj::ScalarCell(inner)) => *inner,
                                _ => Value::from_heap(uid),
                            }
                        } else {
                            Value::UNDEF
                        };
                        self.set_reg(base, dst, v);
                    }
                    Op::StoreUpval { idx, src } => {
                        if let Some(&uid) = self.frames[fidx].upvalues.get(idx as usize) {
                            let sv = self.regs[base + src as usize];
                            self.heap.cell_set(uid, sv);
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
                        let v = match sigil {
                            GlobalSigil::Scalar => {
                                let cid = self.ensure_global_scalar_cell(pkg, name);
                                if !(pkg == SymId::MAIN && name == SymId::UNDERSCORE) {
                                    self.record_scalar_ic4(pkg, name, cid);
                                }
                                self.heap.cell_get(cid)
                            }
                            GlobalSigil::Array => Value::from_heap(self.get_global_array(pkg, name)),
                            GlobalSigil::Hash => Value::from_heap(self.get_global_hash(pkg, name)),
                            GlobalSigil::Code => self.find_sub_in_pkg(pkg, name).unwrap_or(Value::UNDEF),
                            GlobalSigil::Glob => Value::from_heap(self.get_or_create_glob(pkg, name)),
                        };
                        self.set_reg(base, dst, v);
                    }
                    Op::StoreGlobal { sigil, pkg, name, src } => {
                        let v = self.regs[base + src as usize];
                        if sigil == GlobalSigil::Scalar {
                            if pkg == SymId::MAIN && name == SymId::IRS {
                                self.validate_irs(v)?;
                            }
                            let cid = self.ensure_global_scalar_cell(pkg, name);
                            if !(pkg == SymId::MAIN && name == SymId::UNDERSCORE) && !(pkg == SymId::MAIN && name == SymId::IRS) {
                                self.record_scalar_ic4(pkg, name, cid);
                            }
                            self.heap.cell_set(cid, v);
                        } else if sigil == GlobalSigil::Glob {
                            // Typeglob assignment `*foo = \&bar` or `*FH = *OTHER`
                            if let Some(target) = v.as_heap() {
                                match self.heap.get(target) {
                                    Some(HeapObj::Closure { .. }) => {
                                        self.set_sub_val(pkg, name, v);
                                    }
                                    Some(HeapObj::Glob(src_g)) => {
                                        for e in &mut self.container_ic4 {
                                            e.1 = SymId::EMPTY;
                                        }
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
                                    _ => {}
                                }
                            }
                        }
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
                    Op::LoadGlobalByName { dst, sigil, name_reg } => {
                        let n = self.regs[base + name_reg as usize].to_perl_string(&self.heap, &self.interner).into_owned();
                        let sym = self.interner.intern(&n);
                        let pkg = self.frames[fidx].package;
                        let v = if sigil == GlobalSigil::Scalar {
                            self.get_global_scalar(pkg, sym)
                        } else {
                            Value::UNDEF
                        };
                        self.set_reg(base, dst, v);
                    }
                    Op::SaveLocalGlobal { sigil, pkg, name } => {
                        if sigil == GlobalSigil::Scalar {
                            let old = self.get_global_scalar(pkg, name);
                            self.heap.retain(old);
                            self.local_undo.push(LocalUndo::GlobalScalar { pkg, name, old });
                        }
                    }
                    Op::SaveLocalElem { target, key, is_hash } => {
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
                                let old = if let Some(HeapObj::Array(arr)) = self.heap.get(id) {
                                    arr.get(idx).copied()
                                } else {
                                    None
                                };
                                if let Some(o) = old { self.heap.retain(o); }
                                self.local_undo.push(LocalUndo::ArrayElem { id, idx, old });
                            }
                        }
                    }
                    Op::LoadArgsArray { dst } => {
                        let aid = self.current_args_array();
                        self.set_reg(base, dst, Value::from_heap(aid));
                    }
                    Op::LoadArgElem { dst, idx } => {
                        let f = &self.frames[fidx];
                        let v = if let Some(aid) = f.args_id {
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
                        self.set_reg(base, dst, v);
                    }
                    Op::LoadPackage { dst } => {
                        let p = self.interner.resolve(self.frames[fidx].package).to_owned();
                        let v = self.heap.alloc_str(p);
                        self.set_reg_owned(base, dst, v);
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
                    Op::ArrayPush { arr, val } => {
                        let av = self.regs[base + arr as usize];
                        let vv = self.regs[base + val as usize];
                        let mut pushed = false;
                        if let Some(tid) = av.as_ref_target(&self.heap).or_else(|| av.as_heap()) {
                            if let Some(HeapObj::Array(a)) = self.heap.get_mut(tid) {
                                a.push(vv);
                                pushed = true;
                            }
                        }
                        if pushed {
                            self.heap.retain(vv);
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
                    Op::NewHashFromList { dst } => {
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
                        let id = self.heap.alloc(HeapObj::Hash(map));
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
                        let arr_v = self.regs[base + dst_arr as usize];
                        let str_v = self.regs[base + src_str as usize];
                        let Some(arr_id) = arr_v.as_heap() else {
                            return Ok(());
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
                        // Reuse existing Vec capacity on @arr (zero Vec alloc/free per line!)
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
                    Op::SplitLitToArray { dst_arr, src_str, sep_idx } => {
                        let arr_v = self.regs[base + dst_arr as usize];
                        let str_v = self.regs[base + src_str as usize];
                        let Some(arr_id) = arr_v.as_heap() else {
                            return Ok(());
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
                        let v = self.regs[base + src as usize];
                        if let Some(tid) = v.as_ref_target(&self.heap) {
                            let out = if sigil == GlobalSigil::Scalar {
                                match self.heap.get(tid) {
                                    Some(HeapObj::ScalarCell(inner)) => *inner,
                                    _ => Value::from_heap(tid),
                                }
                            } else {
                                Value::from_heap(tid)
                            };
                            self.set_reg(base, dst, out);
                        } else {
                            self.set_reg_owned(base, dst, Value::UNDEF);
                        }
                    }
                    Op::ArrayLen { dst, arr } => {
                        let v = self.regs[base + arr as usize];
                        let len = match v.as_heap().and_then(|id| self.heap.get(id)) {
                            Some(HeapObj::Array(a)) => a.len() as i64,
                            Some(HeapObj::Hash(h)) => h.len() as i64,
                            _ => 0,
                        };
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(len));
                    }
                    Op::ArrayLastIdx { dst, arr } => {
                        let v = self.regs[base + arr as usize];
                        let last = match v.as_heap().and_then(|id| self.heap.get(id)) {
                            Some(HeapObj::Array(a)) => a.len() as i64 - 1,
                            _ => -1,
                        };
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(last));
                    }
                    Op::ArrayToList { arr } => {
                        let v = self.regs[base + arr as usize];
                        if let Some(id) = v.as_ref_target(&self.heap).or_else(|| v.as_heap()) {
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
                    Op::JoinArrayWithListSep { dst, arr } => {
                        let sep = self.get_global_scalar_str(SymId::MAIN, SymId::LIST_SEP);
                        let v = self.regs[base + arr as usize];
                        let joined = if let Some(id) = v.as_ref_target(&self.heap).or_else(|| v.as_heap()) {
                            if let Some(HeapObj::Array(a)) = self.heap.get(id) {
                                let mut out = String::new();
                                for (idx, item) in a.iter().enumerate() {
                                    if idx > 0 {
                                        out.push_str(&sep);
                                    }
                                    out.push_str(&item.to_perl_string(&self.heap, &self.interner));
                                }
                                out
                            } else {
                                String::new()
                            }
                        } else {
                            String::new()
                        };
                        let sv = self.heap.alloc_str(joined);
                        self.set_reg_owned(base, dst, sv);
                    }
                    Op::HashToList { arr_or_hash } => {
                        let v = self.regs[base + arr_or_hash as usize];
                        if let Some(id) = v.as_heap() {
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
                    Op::AssignListToArray { dst } => {
                        let items = std::mem::take(&mut self.list_buf);
                        if let Some(id) = self.regs[base + dst as usize].as_heap() {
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
                    }
                    Op::AssignListToHash { dst } => {
                        let items = std::mem::take(&mut self.list_buf);
                        if let Some(id) = self.regs[base + dst as usize].as_heap() {
                            let mut map = PerlHash::new();
                            let mut i = 0;
                            while i < items.len() {
                                let k = items[i].to_perl_string(&self.heap, &self.interner);
                                let v = items.get(i + 1).copied().unwrap_or(Value::UNDEF);
                                if let Some(old) = map.insert_borrowed(&k, v) {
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
                        }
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
                        if let Some(id) = self.regs[base + dst as usize].as_heap() {
                            let old = if let Some(HeapObj::Array(a)) = self.heap.get_mut(id) {
                                std::mem::replace(a, tail)
                            } else {
                                tail
                            };
                            for ov in old {
                                self.heap.release(ov);
                            }
                        }
                    }
                    Op::ListBufTailToHash { dst, from } => {
                        let f = from as usize;
                        let mut map = PerlHash::new();
                        let mut i = f;
                        while i < self.list_buf.len() {
                            let v = self.list_buf.get(i + 1).copied().unwrap_or(Value::UNDEF);
                            let old = {
                                let k = self.list_buf[i].to_perl_string(&self.heap, &self.interner);
                                map.insert_borrowed(&k, v)
                            };
                            self.heap.retain(v);
                            if let Some(old) = old {
                                self.heap.release(old);
                            }
                            i += 2;
                        }
                        if let Some(id) = self.regs[base + dst as usize].as_heap() {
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
                        let v = self.regs[base + src as usize];
                        if let Some(tid) = v.as_ref_target(&self.heap) {
                            match sigil {
                                GlobalSigil::Array => {
                                    let items = match self.heap.get(tid) {
                                        Some(HeapObj::Array(a)) => a.clone(),
                                        _ => Vec::new(),
                                    };
                                    for x in items {
                                        self.heap.retain(x);
                                        self.list_buf.push(x);
                                    }
                                }
                                GlobalSigil::Hash => {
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
                                _ => {}
                            }
                        }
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
                                while (cur.len() < sb.len() || (cur.len() == sb.len() && cur <= sb)) && guard < 100_000 {
                                    let sv = self.heap.alloc_str(cur.clone());
                                    self.list_buf.push(sv);
                                    if cur == sb {
                                        break;
                                    }
                                    match perl_str_inc(&cur) {
                                        Some(next) => cur = next,
                                        None => break,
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
                    Op::ArrayGetImm { dst, target, idx } => {
                        let mut tv = self.regs[base + target as usize];
                        if tv.is_undef() {
                            let v = self.heap.take_scratch_vec();
                            let rv = self.heap.alloc_array_ref(v);
                            self.set_reg_owned(base, target, rv);
                            tv = rv;
                        }
                        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                        let out = if let Some(id) = tid {
                            match self.heap.get(id) {
                                Some(HeapObj::Array(arr)) => arr.get(idx as usize).copied().unwrap_or(Value::UNDEF),
                                _ => Value::UNDEF,
                            }
                        } else {
                            Value::UNDEF
                        };
                        self.set_reg(base, dst, out);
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
                        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                        let out = if let Some(id) = tid {
                            if is_hash {
                                if kv.is_small_str() {
                                    match self.heap.get(id) {
                                        Some(HeapObj::Hash(m)) => m.get_by_val(kv, "").unwrap_or(Value::UNDEF),
                                        _ => Value::UNDEF,
                                    }
                                } else {
                                    let k = kv.to_perl_string(&self.heap, &self.interner);
                                    match self.heap.get(id) {
                                        Some(HeapObj::Hash(m)) => m.get_str(&k).unwrap_or(Value::UNDEF),
                                        _ => Value::UNDEF,
                                    }
                                }
                            } else {
                                let mut idx = kv.to_i64(&self.heap);
                                match self.heap.get(id) {
                                    Some(HeapObj::Array(arr)) => {
                                        if idx < 0 { idx += arr.len() as i64; }
                                        if idx >= 0 {
                                            arr.get(idx as usize).copied().unwrap_or(Value::UNDEF)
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
                    }
                    Op::IndexSet { target, key, val, is_hash } => {
                        let mut tv = self.regs[base + target as usize];
                        let kv = self.regs[base + key as usize];
                        let vv = self.regs[base + val as usize];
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
                        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                        if let Some(id) = tid {
                            if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                                self.heap.cell_set(id, vv);
                            } else if is_hash {
                                let sbuf: [u8; 6];
                                let owned: String;
                                let k_ref: &str = if let Some((b, l)) = kv.as_small_str() {
                                    sbuf = b;
                                    unsafe { std::str::from_utf8_unchecked(&sbuf[..l]) }
                                } else {
                                    owned = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                                    owned.as_str()
                                };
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
                                let mut idx = kv.to_i64(&self.heap);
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
                    Op::ArraySetImm { target, idx, val } => {
                        let mut tv = self.regs[base + target as usize];
                        let vv = self.regs[base + val as usize];
                        if tv.is_undef() {
                            let v = self.heap.take_scratch_vec();
                            let rv = self.heap.alloc_array_ref(v);
                            self.set_reg_owned(base, target, rv);
                            tv = rv;
                        }
                        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                        if let Some(id) = tid {
                            if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                                self.heap.cell_set(id, vv);
                            } else {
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
                                if let Some(ov) = old {
                                    self.heap.release(ov);
                                }
                            }
                        }
                    }
                    Op::HashSetConst { target, key_idx, val } => {
                        let fid = self.frames[self.frames.len() - 1].func_id as usize;
                        let kv = self.subs[fid].const_str_vals[key_idx as usize];
                        let mut tv = self.regs[base + target as usize];
                        let vv = self.regs[base + val as usize];
                        if tv.is_undef() {
                            let rv = self.heap.alloc_hash_ref(PerlHash::new());
                            self.set_reg_owned(base, target, rv);
                            tv = rv;
                        }
                        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                        if let Some(id) = tid {
                            if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                                self.heap.cell_set(id, vv);
                            } else {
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
                    }
                    Op::HashInc { target, key, delta, dst, is_post, want_val, magic_str } => {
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
                            return Ok(());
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
                            return Ok(());
                        }
                        // Fallback for floats, BigInts, or magic string increment (`++` only)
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
                            return Ok(());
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
                                } else {
                                    // Promote Small/SmallKeys/MedKeys -> Map when inserting a >15B key!
                                    if !matches!(m, PerlHash::Map(_)) {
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
                            return Ok(());
                        }
                        // Fallback for floats, BigInts, or magic string increment (`++` only)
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
                    Op::IndexExists { dst, target, key, is_hash } => {
                        let tv = self.regs[base + target as usize];
                        let kv = self.regs[base + key as usize];
                        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                        let exists = if let Some(id) = tid {
                            if is_hash {
                                if kv.is_small_str() {
                                    matches!(self.heap.get(id), Some(HeapObj::Hash(m)) if m.get_by_val(kv, "").is_some())
                                } else {
                                    let k = kv.to_perl_string(&self.heap, &self.interner);
                                    matches!(self.heap.get(id), Some(HeapObj::Hash(m)) if m.contains_key(&k))
                                }
                            } else {
                                let idx = kv.to_i64(&self.heap);
                                matches!(self.heap.get(id), Some(HeapObj::Array(a)) if idx >= 0 && (idx as usize) < a.len())
                            }
                        } else {
                            false
                        };
                        let res = if exists { Value::ONE } else { self.heap.alloc_str(String::new()) };
                        self.set_reg_owned(base, dst, res);
                    }
                    Op::IndexDelete { dst, target, key, is_hash } => {
                        let tv = self.regs[base + target as usize];
                        let kv = self.regs[base + key as usize];
                        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                        let removed = if let Some(id) = tid {
                            if is_hash {
                                let sbuf: [u8; 6];
                                let owned: String;
                                let k_ref: &str = if let Some((b, l)) = kv.as_small_str() {
                                    sbuf = b;
                                    unsafe { std::str::from_utf8_unchecked(&sbuf[..l]) }
                                } else {
                                    owned = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                                    owned.as_str()
                                };
                                if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                                    m.remove(k_ref).unwrap_or(Value::UNDEF)
                                } else {
                                    Value::UNDEF
                                }
                            } else {
                                let idx = kv.to_i64(&self.heap);
                                if let Some(HeapObj::Array(a)) = self.heap.get_mut(id) {
                                    if idx >= 0 && (idx as usize) < a.len() {
                                        let prev = a[idx as usize];
                                        a[idx as usize] = Value::UNDEF;
                                        prev
                                    } else {
                                        Value::UNDEF
                                    }
                                } else {
                                    Value::UNDEF
                                }
                            }
                        } else {
                            Value::UNDEF
                        };
                        self.set_reg_owned(base, dst, removed);
                    }
                    Op::SliceToList { target, is_hash } => {
                        let tv = self.regs[base + target as usize];
                        let indices = std::mem::take(&mut self.list_buf);
                        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                        if let Some(id) = tid {
                            for idx_v in indices {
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
                    }

                    // Fast unboxed 48-bit integer arithmetic with exact i128 (full IV+UV 64-bit) promotion!
                    Op::Add { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        let r = self.num_to_value(va.to_f64(&self.heap) + vb.to_f64(&self.heap));
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::AddImm { dst, src, imm } => {
                        let va = self.regs[base + src as usize];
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
                        let r = self.num_to_value(va.to_f64(&self.heap) - vb.to_f64(&self.heap));
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::Mul { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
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
                        let r = self.num_to_value(va.to_f64(&self.heap) * vb.to_f64(&self.heap));
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::Div { dst, a, b } => {
                        let va = self.regs[base + a as usize].to_f64(&self.heap);
                        let vb = self.regs[base + b as usize].to_f64(&self.heap);
                        if vb == 0.0 {
                            return Err(format!("Illegal division by zero at {} line {}.\n", self.current_file(), self.current_line()));
                        }
                        let r = self.num_to_value(va / vb);
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::Mod { dst, a, b } => {
                        let va = self.regs[base + a as usize].to_i64(&self.heap);
                        let vb = self.regs[base + b as usize].to_i64(&self.heap);
                        if vb == 0 {
                            return Err(format!("Illegal modulus zero at {} line {}.\n", self.current_file(), self.current_line()));
                        }
                        let r = Value::from_i64(perl_mod_i64(va, vb), &mut self.heap);
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::Pow { dst, a, b } => {
                        let va = self.regs[base + a as usize].to_f64(&self.heap);
                        let vb = self.regs[base + b as usize].to_f64(&self.heap);
                        let r = self.num_to_value(va.powf(vb));
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::Neg { dst, src } => {
                        let v = self.regs[base + src as usize];
                        if let Some(i) = v.as_inline_int() {
                            self.set_reg_owned(base, dst, Value::from_i48_unchecked(-i));
                        } else {
                            self.set_reg_owned(base, dst, Value::from_f64(-v.to_f64(&self.heap)));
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
                            return Ok(());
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
                    Op::ConcatConst { dst, str_idx, src, is_suffix } => {
                        let fid = self.frames[self.frames.len() - 1].func_id as usize;
                        let va = self.subs[fid].const_str_vals[str_idx as usize];
                        let vb = self.regs[base + src as usize];
                        let mut stack = [0u8; 64];
                        let (first_v, second_v) = if is_suffix { (vb, va) } else { (va, vb) };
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
                        let sb = self.regs[base + src as usize]
                            .to_perl_string(&self.heap, &self.interner)
                            .into_owned();
                        let dst_v = self.regs[base + dst as usize];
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
                    Op::Repeat { dst, a, b, .. } => {
                        let sa = self.regs[base + a as usize].to_perl_string(&self.heap, &self.interner).into_owned();
                        let n = self.regs[base + b as usize].to_i64(&self.heap).max(0) as usize;
                        let nv = self.heap.alloc_str(sa.repeat(n));
                        self.set_reg_owned(base, dst, nv);
                    }

                    // Comparisons (classic Perl true=1, false="")
                    Op::NumEq { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        let eq = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                            ia == ib
                        } else {
                            va.to_f64(&self.heap) == vb.to_f64(&self.heap)
                        };
                        self.set_reg_owned(base, dst, if eq { Value::ONE } else { Value::FALSE });
                    }
                    Op::NumNe { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        let ne = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                            ia != ib
                        } else {
                            va.to_f64(&self.heap) != vb.to_f64(&self.heap)
                        };
                        self.set_reg_owned(base, dst, if ne { Value::ONE } else { Value::FALSE });
                    }
                    Op::NumLt { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        let lt = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                            ia < ib
                        } else {
                            va.to_f64(&self.heap) < vb.to_f64(&self.heap)
                        };
                        self.set_reg_owned(base, dst, if lt { Value::ONE } else { Value::FALSE });
                    }
                    Op::NumLe { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        let le = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                            ia <= ib
                        } else {
                            va.to_f64(&self.heap) <= vb.to_f64(&self.heap)
                        };
                        self.set_reg_owned(base, dst, if le { Value::ONE } else { Value::FALSE });
                    }
                    Op::NumGt { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        let gt = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                            ia > ib
                        } else {
                            va.to_f64(&self.heap) > vb.to_f64(&self.heap)
                        };
                        self.set_reg_owned(base, dst, if gt { Value::ONE } else { Value::FALSE });
                    }
                    Op::NumGe { dst, a, b } => {
                        let va = self.regs[base + a as usize];
                        let vb = self.regs[base + b as usize];
                        let ge = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                            ia >= ib
                        } else {
                            va.to_f64(&self.heap) >= vb.to_f64(&self.heap)
                        };
                        self.set_reg_owned(base, dst, if ge { Value::ONE } else { Value::FALSE });
                    }
                    Op::NumCmp { dst, a, b } => {
                        let fa = self.regs[base + a as usize].to_f64(&self.heap);
                        let fb = self.regs[base + b as usize].to_f64(&self.heap);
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
                    Op::StrEq { dst, a, b } => {
                        let eq = self.regs[base + a as usize].to_perl_string(&self.heap, &self.interner)
                            == self.regs[base + b as usize].to_perl_string(&self.heap, &self.interner);
                        self.set_reg_owned(base, dst, if eq { Value::ONE } else { Value::FALSE });
                    }
                    Op::StrNe { dst, a, b } => {
                        let ne = self.regs[base + a as usize].to_perl_string(&self.heap, &self.interner)
                            != self.regs[base + b as usize].to_perl_string(&self.heap, &self.interner);
                        self.set_reg_owned(base, dst, if ne { Value::ONE } else { Value::FALSE });
                    }
                    Op::StrLt { dst, a, b } => {
                        let lt = self.regs[base + a as usize].to_perl_string(&self.heap, &self.interner)
                            < self.regs[base + b as usize].to_perl_string(&self.heap, &self.interner);
                        self.set_reg_owned(base, dst, if lt { Value::ONE } else { Value::FALSE });
                    }
                    Op::StrLe { dst, a, b } => {
                        let le = self.regs[base + a as usize].to_perl_string(&self.heap, &self.interner)
                            <= self.regs[base + b as usize].to_perl_string(&self.heap, &self.interner);
                        self.set_reg_owned(base, dst, if le { Value::ONE } else { Value::FALSE });
                    }
                    Op::StrGt { dst, a, b } => {
                        let gt = self.regs[base + a as usize].to_perl_string(&self.heap, &self.interner)
                            > self.regs[base + b as usize].to_perl_string(&self.heap, &self.interner);
                        self.set_reg_owned(base, dst, if gt { Value::ONE } else { Value::FALSE });
                    }
                    Op::StrGe { dst, a, b } => {
                        let ge = self.regs[base + a as usize].to_perl_string(&self.heap, &self.interner)
                            >= self.regs[base + b as usize].to_perl_string(&self.heap, &self.interner);
                        self.set_reg_owned(base, dst, if ge { Value::ONE } else { Value::FALSE });
                    }
                    Op::StrCmp { dst, a, b } => {
                        let c = self.regs[base + a as usize].to_perl_string(&self.heap, &self.interner)
                            .cmp(&self.regs[base + b as usize].to_perl_string(&self.heap, &self.interner));
                        let r = match c {
                            std::cmp::Ordering::Less => -1,
                            std::cmp::Ordering::Equal => 0,
                            std::cmp::Ordering::Greater => 1,
                        };
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(r));
                    }
                    Op::BitAnd { dst, a, b } => {
                        let r = Value::from_i64(self.regs[base + a as usize].to_i64(&self.heap) & self.regs[base + b as usize].to_i64(&self.heap), &mut self.heap);
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::BitOr { dst, a, b } => {
                        let r = Value::from_i64(self.regs[base + a as usize].to_i64(&self.heap) | self.regs[base + b as usize].to_i64(&self.heap), &mut self.heap);
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::BitXor { dst, a, b } => {
                        let r = Value::from_i64(self.regs[base + a as usize].to_i64(&self.heap) ^ self.regs[base + b as usize].to_i64(&self.heap), &mut self.heap);
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::BitNot { dst, src } => {
                        let r = Value::from_i64(!self.regs[base + src as usize].to_i64(&self.heap), &mut self.heap);
                        self.set_reg_owned(base, dst, r);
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
                        let b = !self.regs[base + src as usize].is_truthy(&self.heap);
                        self.set_reg_owned(base, dst, if b { Value::ONE } else { Value::FALSE });
                    }
                    Op::IsDefined { dst, src } => {
                        let d = self.regs[base + src as usize].is_defined(&self.heap);
                        self.set_reg_owned(base, dst, if d { Value::ONE } else { Value::FALSE });
                    }
                    Op::Xor { dst, a, b } => {
                        let ba = self.regs[base + a as usize].is_truthy(&self.heap);
                        let bb = self.regs[base + b as usize].is_truthy(&self.heap);
                        self.set_reg_owned(base, dst, if ba ^ bb { Value::ONE } else { Value::FALSE });
                    }

                    // Control flow
                    Op::Jump { target } => {
                        self.frames[fidx].ip = target as usize;
                    }
                    Op::JumpIfTrue { cond, target } => {
                        if self.regs[base + cond as usize].is_truthy(&self.heap) {
                            self.frames[fidx].ip = target as usize;
                        }
                    }
                    Op::JumpIfFalse { cond, target } => {
                        if !self.regs[base + cond as usize].is_truthy(&self.heap) {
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
                        let arr_v = self.regs[base + list_arr as usize];
                        let item = match arr_v.as_heap().and_then(|id| self.heap.get(id)) {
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

                    // Closures & calls
                    Op::BlessConst { dst, obj, pkg } => {
                        let ov = self.regs[base + obj as usize];
                        if let Some(tid) = ov.as_ref_target(&self.heap) {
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
                        let args = std::mem::take(&mut self.list_buf);
                        let res = self.call_named_sub(pkg, name, args, ctx)?;
                        self.set_reg_owned(base, dst, res);
                    }
                    Op::CallValue { dst, callee, ctx } => {
                        let cv = self.regs[base + callee as usize];
                        let args = std::mem::take(&mut self.list_buf);
                        let res = self.call_value(cv, args, ctx)?;
                        self.set_reg_owned(base, dst, res);
                    }
                    Op::CallMethod { dst, invocant, method, super_call, ctx } => {
                        let inv = self.regs[base + invocant as usize];
                        let pkg = if let Some(tid) = inv.as_ref_target(&self.heap) {
                            match self.heap.blessed(tid) {
                                Some(p) => p,
                                None => return Err("Can't call method on unblessed reference".to_owned()),
                            }
                        } else {
                            let s = inv.to_perl_string(&self.heap, &self.interner).into_owned();
                            self.interner.intern(&s)
                        };
                        // Fast 16-entry direct-mapped polymorphic inline cache for hot Perl method calls.
                        if !super_call && ctx != Context::List && self.method_ic16_epoch == self.isa_epoch {
                            let slot_idx = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
                            let (cp, cm, hit_fid) = self.method_ic16[slot_idx];
                            if cp == pkg && cm == method && hit_fid != u32::MAX {
                                self.list_written = false;
                                self.push_frame_from_list_buf(hit_fid, Some(inv), Some(dst), ctx);
                                return Ok(());
                            }
                        }
                        let lookup_pkg = if super_call { self.frames[fidx].package } else { pkg };
                        let found = self.lookup_method(lookup_pkg, method, super_call);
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
                            SubEntry::Perl(fid_c) => {
                                if !is_autoload && !super_call {
                                    self.record_method_ic16(pkg, method, fid_c);
                                }
                                if !is_autoload && ctx != Context::List {
                                    self.push_frame_from_list_buf(fid_c, Some(inv), Some(dst), ctx);
                                    return Ok(());
                                }
                                let mut args = std::mem::take(&mut self.list_buf);
                                self.heap.retain(inv);
                                args.insert(0, inv);
                                let res = self.exec_func(fid_c, args, Vec::new(), ctx)?;
                                self.set_reg_owned(base, dst, res);
                            }
                            SubEntry::Native(f) => {
                                let mut args = std::mem::take(&mut self.list_buf);
                                self.heap.retain(inv);
                                args.insert(0, inv);
                                let r = f(self, args.clone(), ctx);
                                for a in args { self.heap.release(a); }
                                let v = r?;
                                if ctx == Context::List && !self.list_written {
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
                        }
                    }
                    Op::CallMethodDyn { dst, invocant, method_reg, ctx } => {
                        let inv = self.regs[base + invocant as usize];
                        let mname = self.regs[base + method_reg as usize]
                            .to_perl_string(&self.heap, &self.interner)
                            .into_owned();
                        let method = self.interner.intern(&mname);
                        let pkg = if let Some(tid) = inv.as_ref_target(&self.heap) {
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
                            SubEntry::Perl(fid_c) => {
                                // Non-recursive frame push for Perl method calls (saves host stack + recursion overhead).
                                if !is_autoload && ctx != Context::List {
                                    self.push_frame(fid_c, args, Vec::new(), Some(dst), ctx, false);
                                    return Ok(());
                                }
                                let res = self.exec_func(fid_c, args, Vec::new(), ctx)?;
                                self.set_reg_owned(base, dst, res);
                            }
                            SubEntry::Native(f) => {
                                let r = f(self, args.clone(), ctx);
                                for a in args { self.heap.release(a); }
                                let v = r?;
                                if ctx == Context::List && !self.list_written {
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
                        }
                    }
                    Op::CallBuiltin { dst, id, fh_reg, ctx } => {
                        let bid = BuiltinId::from_u16(id).unwrap();
                        // Fast zero-clone inline path for `split(' ', $_)` (used heavily by `-n -a`)
                        if bid == BuiltinId::Split && ctx == Context::List && self.list_buf.len() == 2 {
                            let pat_v = self.list_buf[0];
                            let is_space = pat_v
                                .as_small_str()
                                .map(|(b, l)| l == 1 && b[0] == b' ')
                                .unwrap_or(false);
                            if is_space {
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
                                if let Some(sl) = slen {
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
                                    self.set_reg_owned(base, dst, Value::from_i48_unchecked(count));
                                    return Ok(());
                                }
                            }
                        }
                        let fh_val = if fh_reg != u16::MAX {
                            Some(self.regs[base + fh_reg as usize])
                        } else {
                            None
                        };
                        let mut args = std::mem::take(&mut self.list_buf);
                        let res = builtins::call_builtin(self, bid, args.clone(), fh_val, ctx);
                        for a in args.drain(..) {
                            if a.is_heap() {
                                self.heap.release(a);
                            }
                        }
                        if self.list_buf.is_empty() && args.capacity() > self.list_buf.capacity() {
                            self.list_buf = args;
                        }
                        let val = res?;
                        if ctx == Context::List && !is_list_builtin(bid) {
                            for old in self.list_buf.drain(..) {
                                self.heap.release(old);
                            }
                            self.heap.retain(val);
                            self.list_buf.push(val);
                        }
                        self.set_reg_owned(base, dst, val);
                    }
                    Op::SortList { cmp_reg, dst, ctx } => {
                        let mut items = std::mem::take(&mut self.list_buf);
                        if cmp_reg == u16::MAX {
                            items.sort_by(|&a, &b| {
                                let sa = a.to_perl_string(&self.heap, &self.interner);
                                let sb = b.to_perl_string(&self.heap, &self.interner);
                                sa.cmp(&sb)
                            });
                        } else {
                            let cb = self.regs[base + cmp_reg as usize];
                            // Insertion/merge sort using Perl comparator setting `$a` and `$b`
                            let mut err_out: Option<String> = None;
                            items.sort_by(|&a, &b| {
                                if err_out.is_some() { return std::cmp::Ordering::Equal; }
                                self.set_global_scalar(SymId::MAIN, SymId::A, a);
                                self.set_global_scalar(SymId::MAIN, SymId::B, b);
                                match self.call_value(cb, Vec::new(), Context::Scalar) {
                                    Ok(v) => {
                                        let n = v.to_f64(&self.heap);
                                        if n < 0.0 { std::cmp::Ordering::Less }
                                        else if n > 0.0 { std::cmp::Ordering::Greater }
                                        else { std::cmp::Ordering::Equal }
                                    }
                                    Err(e) => {
                                        err_out = Some(e);
                                        std::cmp::Ordering::Equal
                                    }
                                }
                            });
                            if let Some(e) = err_out {
                                return Err(e);
                            }
                        }
                        let len = items.len() as i64;
                        if ctx == Context::List {
                            self.list_buf = items;
                        } else {
                            for v in items { self.heap.release(v); }
                        }
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(len));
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
                        let text = self.regs[base + target as usize]
                            .to_perl_string(&self.heap, &self.interner)
                            .into_owned();
                        let res = self.exec_match(&rx, &text, negated, ctx);
                        self.set_reg_owned(base, dst, res);
                    }
                    Op::MatchRegexDyn { dst, target, pat_reg, flags_str, negated, ctx } => {
                        let pv = self.regs[base + pat_reg as usize];
                        let rx = if let Some(id) = pv.as_heap().filter(|id| matches!(self.heap.get(*id), Some(HeapObj::Regex(_)))) {
                            match self.heap.get(id) {
                                Some(HeapObj::Regex(r)) => Rc::clone(r),
                                _ => unreachable!(),
                            }
                        } else {
                            let pat = pv.to_perl_string(&self.heap, &self.interner).into_owned();
                            let fs = self.subs[fid].const_strs[flags_str as usize].clone();
                            self.regex_cache.get_or_compile(&pat, RegexFlags::from_str(&fs))?
                        };
                        let text = self.regs[base + target as usize]
                            .to_perl_string(&self.heap, &self.interner)
                            .into_owned();
                        let res = self.exec_match(&rx, &text, negated, ctx);
                        self.set_reg_owned(base, dst, res);
                    }
                    Op::MakeQr { dst, rx_idx } => {
                        let rx = self.get_or_compile_sub_regex(fid, rx_idx)?;
                        let id = self.heap.alloc(HeapObj::Regex(rx));
                        self.set_reg_owned(base, dst, Value::from_heap(id));
                    }
                    Op::MakeQrDyn { dst, pat_reg, flags_str } => {
                        let pat = self.regs[base + pat_reg as usize]
                            .to_perl_string(&self.heap, &self.interner)
                            .into_owned();
                        let fs = self.subs[fid].const_strs[flags_str as usize].clone();
                        let rx = self.regex_cache.get_or_compile(&pat, RegexFlags::from_str(&fs))?;
                        let id = self.heap.alloc(HeapObj::Regex(rx));
                        self.set_reg_owned(base, dst, Value::from_heap(id));
                    }
                    Op::SubstRegex { dst, target_out, target, rx_idx, repl_reg, negated, non_destructive } => {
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
                        let (new_text_opt, count, match_info) =
                            exec_subst_pure(&rx, text_ref, repl_ref, need_match_vars);
                        if let Some(info) = match_info {
                            self.apply_match_info(info);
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
                                self.heap.alloc_str(String::new())
                            } else {
                                Value::from_i48_unchecked(count as i64)
                            };
                            self.set_reg_owned(base, dst, rv);
                        }
                    }
                    Op::SubstRegexDyn { dst, target_out, target, pat_reg, flags_str, repl_reg, negated, non_destructive } => {
                        let pat = self.regs[base + pat_reg as usize].to_perl_string(&self.heap, &self.interner).into_owned();
                        let fs = self.subs[fid].const_strs[flags_str as usize].clone();
                        let rx = self.regex_cache.get_or_compile(&pat, RegexFlags::from_str(&fs))?;
                        let text = self.regs[base + target as usize].to_perl_string(&self.heap, &self.interner).into_owned();
                        let repl = self.regs[base + repl_reg as usize].to_perl_string(&self.heap, &self.interner).into_owned();
                        let (new_text, count) = self.exec_subst(&rx, &text, &repl);
                        let tv = self.heap.alloc_str(new_text);
                        self.set_reg_owned(base, target_out, tv);
                        if non_destructive {
                            self.set_reg(base, dst, tv);
                        } else {
                            let hit = if negated { count == 0 } else { count > 0 };
                            let rv = if !hit { self.heap.alloc_str(String::new()) } else { Value::from_i48_unchecked(count as i64) };
                            self.set_reg_owned(base, dst, rv);
                        }
                    }
                    Op::SubstRegexEval { dst, target_out, target, rx_idx, eval_sub_idx, negated, non_destructive } => {
                        let rx = self.get_or_compile_sub_regex(fid, rx_idx)?;
                        let text = self.regs[base + target as usize].to_perl_string(&self.heap, &self.interner).into_owned();
                        let eval_fid = self.subs[fid].sub_protos[eval_sub_idx as usize];
                        let (new_text, count) = self.exec_subst_eval(&rx, &text, eval_fid)?;
                        let tv = self.heap.alloc_str(new_text);
                        self.set_reg_owned(base, target_out, tv);
                        if non_destructive {
                            self.set_reg(base, dst, tv);
                        } else {
                            let hit = if negated { count == 0 } else { count > 0 };
                            let rv = if !hit { self.heap.alloc_str(String::new()) } else { Value::from_i48_unchecked(count as i64) };
                            self.set_reg_owned(base, dst, rv);
                        }
                    }
                    Op::Translit { dst, target_out, target, search_str, replace_str, flags_str, negated, non_destructive } => {
                        let text = self.regs[base + target as usize].to_perl_string(&self.heap, &self.interner).into_owned();
                        let s = self.subs[fid].const_strs[search_str as usize].clone();
                        let r = self.subs[fid].const_strs[replace_str as usize].clone();
                        let f = RegexFlags::from_str(&self.subs[fid].const_strs[flags_str as usize]);
                        let (new_text, count) = apply_tr(&text, &s, &r, f);
                        let tv = self.heap.alloc_str(new_text);
                        self.set_reg_owned(base, target_out, tv);
                        if non_destructive {
                            self.set_reg(base, dst, tv);
                        } else {
                            let hit = if negated { count == 0 } else { count > 0 };
                            let rv = if !hit { self.heap.alloc_str(String::new()) } else { Value::from_i48_unchecked(count as i64) };
                            self.set_reg_owned(base, dst, rv);
                        }
                    }
                    Op::LoadCapture { dst, idx } => {
                        let val = self
                            .last_captures
                            .get(idx as usize - 1)
                            .and_then(|o| o.clone())
                            .map(|s| self.heap.alloc_str(s))
                            .unwrap_or(Value::UNDEF);
                        self.set_reg_owned(base, dst, val);
                    }

                    // File I/O, shell, eval, modules
                    Op::Readline { dst, fh_reg, ctx } => {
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
                                // Fast path: reuse existing dst String buffer when reading `\n`-delimited lines!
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
                    }
                    Op::Glob { dst, pat_str, ctx } => {
                        let pat = self.subs[fid].const_strs[pat_str as usize].clone();
                        let pv = self.heap.alloc_str(pat);
                        let res = builtins::call_builtin(self, BuiltinId::Glob, vec![pv], None, ctx)?;
                        self.heap.release(pv);
                        self.set_reg_owned(base, dst, res);
                    }
                    Op::Qx { dst, cmd_reg, ctx } => {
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
                    Op::FileTest { dst, flag, operand } => {
                        let op_v = self.regs[base + operand as usize];
                        let r = builtins::eval_file_test(self, flag, op_v);
                        self.set_reg_owned(base, dst, r);
                    }
                    Op::PushTry { catch_target, dst } => {
                        let empty = self.heap.alloc_str(String::new());
                        self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, empty);
                        self.heap.release(empty);
                        self.try_stack.push(TryFrame {
                            frame_depth: self.frames.len(),
                            catch_ip: catch_target as usize,
                            dst_reg: dst,
                            local_undo_mark: self.local_undo.len(),
                        });
                    }
                    Op::PopTry => {
                        self.try_stack.pop();
                    }
                    Op::EvalString { dst, src, ctx } => {
                        let code = self.regs[base + src as usize].to_perl_string(&self.heap, &self.interner).into_owned();
                        let pkg = self.frames[fidx].package;
                        let empty = self.heap.alloc_str(String::new());
                        self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, empty);
                        self.heap.release(empty);
                        match self.compile_eval_str(&code, pkg) {
                            Ok(eval_fid) => {
                                match self.exec_func(eval_fid, Vec::new(), Vec::new(), ctx) {
                                    Ok(v) => self.set_reg_owned(base, dst, v),
                                    Err(e) => {
                                        let ev = self.heap.alloc_str(e);
                                        self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, ev);
                                        self.heap.release(ev);
                                        self.set_reg_owned(base, dst, Value::UNDEF);
                                    }
                                }
                                // Drop compiled eval bytecode if no closures reference it? Keep minimal:
                                // trim regex cache naturally via bounded FIFO.
                            }
                            Err(e) => {
                                let ev = self.heap.alloc_str(format!("{}\n", e));
                                self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, ev);
                                self.heap.release(ev);
                                self.set_reg_owned(base, dst, Value::UNDEF);
                            }
                        }
                    }
                    Op::DoFile { dst, path_reg, .. } => {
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
                    }
                    Op::RequireModule { dst, spec_reg, is_bareword } => {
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
                    }
                    Op::UseModule { negated, mod_sym, has_args } => {
                        let mod_name = self.interner.resolve(mod_sym).to_owned();
                        let args = if has_args {
                            Some(std::mem::take(&mut self.list_buf))
                        } else {
                            None
                        };
                        let pkg = self.frames[fidx].package;
                        stdlib::load_module(self, &mod_name, negated, args, pkg)?;
                    }
                    Op::ClearCaseBuf => self.case_buf.clear(),
                    Op::PushCaseMode { mode } => {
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
                    Op::PushCaseText { src } => {
                        let s = self.regs[base + src as usize].to_perl_string(&self.heap, &self.interner).into_owned();
                        self.case_buf.push((None, s));
                    }
                    Op::ApplyCaseModes { dst, .. } => {
                        let buf = std::mem::take(&mut self.case_buf);
                        let out = apply_case_modes(buf);
                        let sv = self.heap.alloc_str(out);
                        self.set_reg_owned(base, dst, sv);
                    }
                    Op::SetPackage { pkg } => {
                        self.frames[fidx].package = pkg;
                        self.current_pkg = pkg;
                    }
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
                                while self.try_stack.last().map(|t| t.frame_depth > target_depth).unwrap_or(false) {
                                    self.try_stack.pop();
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
                        self.restore_locals_to(tf.local_undo_mark);
                        let err_val = self.heap.alloc_str(err);
                        self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, err_val);
                        self.heap.release(err_val);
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
        let rx = Rc::new(CompiledRegex::compile(&pat, RegexFlags::from_str(&flags_s))?);
        self.subs[fid].regexes[rx_idx as usize] = Some(Rc::clone(&rx));
        Ok(rx)
    }

    fn exec_match(&mut self, rx: &CompiledRegex, text: &str, negated: bool, ctx: Context) -> Value {
        if rx.flags.global && ctx == Context::List {
            let matches = rx.find_all(text);
            self.list_buf.clear();
            let mut count = 0i64;
            for m in &matches {
                if !m.captures.is_empty() {
                    for c in &m.captures {
                        let v = match c {
                            Some((s, e)) => self.heap.alloc_str(text[*s..*e].to_owned()),
                            None => Value::UNDEF,
                        };
                        self.list_buf.push(v);
                        count += 1;
                    }
                } else {
                    let v = self.heap.alloc_str(text[m.full_span.0..m.full_span.1].to_owned());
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
            self.last_match_pos.min(text.len())
        } else {
            0
        };
        if let Some(m) = rx.find_from(text, start) {
            self.record_match(text, &m);
            if rx.flags.global {
                self.last_match_pos = m.full_span.1;
            }
            if ctx == Context::List && !negated {
                self.list_buf.clear();
                if !m.captures.is_empty() {
                    for c in &m.captures {
                        let v = match c {
                            Some((s, e)) => self.heap.alloc_str(text[*s..*e].to_owned()),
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
                self.heap.alloc_str(String::new())
            } else {
                Value::ONE
            }
        } else {
            if rx.flags.global && !rx.flags.keep_pos {
                self.last_match_pos = 0;
            }
            if ctx == Context::List {
                self.list_buf.clear();
            }
            if negated {
                Value::ONE
            } else {
                self.heap.alloc_str(String::new())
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
        if !info.captures.is_empty() {
            self.last_captures = info.captures;
            if let Some(last_cap) = self.last_captures.iter().rev().flatten().next() {
                let lp = self.heap.alloc_str(last_cap.clone());
                self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, lp);
                self.heap.release(lp);
            }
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
        }
        if !m.captures.is_empty() {
            let nc = m.captures.len();
            if self.last_captures.len() != nc {
                self.last_captures.resize(nc, None);
            }
            for (i, c) in m.captures.iter().enumerate() {
                if let Some((s, e)) = *c {
                    match &mut self.last_captures[i] {
                        Some(buf) => {
                            buf.clear();
                            buf.push_str(&text[s..e]);
                        }
                        slot @ None => {
                            *slot = Some(text[s..e].to_owned());
                        }
                    }
                } else {
                    self.last_captures[i] = None;
                }
            }
            if self.uses_match_vars {
                if let Some(last_cap) = self.last_captures.iter().rev().flatten().next() {
                    let lp = self.heap.alloc_str(last_cap.clone());
                    self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, lp);
                    self.heap.release(lp);
                }
            }
        } else {
            self.last_captures.clear();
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

    fn exec_subst_eval(&mut self, rx: &CompiledRegex, text: &str, eval_fid: u32) -> VmResult<(String, usize)> {
        let mut out = String::with_capacity(text.len());
        let mut pos = 0usize;
        let mut count = 0usize;

        loop {
            let Some(m) = rx.find_from(text, pos) else {
                break;
            };
            self.record_match(text, &m);
            out.push_str(&text[pos..m.full_span.0]);
            let val = self.exec_func(eval_fid, Vec::new(), Vec::new(), Context::Scalar)?;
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

fn universal_isa(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(vm.heap.alloc_str(String::new()));
    }
    let inv = args[0];
    let target_name = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
    let pkg = if let Some(tid) = inv.as_ref_target(&vm.heap) {
        match vm.heap.blessed(tid) {
            Some(p) => p,
            None => return Ok(vm.heap.alloc_str(String::new())),
        }
    } else {
        let s = inv.to_perl_string(&vm.heap, &vm.interner).into_owned();
        vm.interner.intern(&s)
    };
    let mro = vm.resolve_mro(pkg);
    let hit = mro.iter().any(|&p| vm.interner.resolve(p) == target_name);
    Ok(if hit { Value::ONE } else { vm.heap.alloc_str(String::new()) })
}

fn universal_can(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let inv = args[0];
    let method_name = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
    let msym = vm.interner.intern(&method_name);
    let pkg = if let Some(tid) = inv.as_ref_target(&vm.heap) {
        match vm.heap.blessed(tid) {
            Some(p) => p,
            None => return Ok(Value::UNDEF),
        }
    } else {
        let s = inv.to_perl_string(&vm.heap, &vm.interner).into_owned();
        vm.interner.intern(&s)
    };
    let mro = vm.resolve_mro(pkg);
    for cls in mro {
        if let Some(code) = vm.find_sub_in_pkg(cls, msym) {
            vm.heap.retain(code);
            return Ok(code);
        }
    }
    Ok(Value::UNDEF)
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
    )
}

struct MatchInfo {
    amp_vars: Option<(String, String, String)>,
    captures: Vec<Option<String>>,
}

fn exec_subst_pure(
    rx: &CompiledRegex,
    text: &str,
    repl: &str,
    need_match_vars: bool,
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
            let info = if let Some((s, e)) = last_span {
                if need_match_vars {
                    Some(MatchInfo {
                        amp_vars: Some((
                            text[..s].to_owned(),
                            text[s..e].to_owned(),
                            text[e..].to_owned(),
                        )),
                        captures: Vec::new(),
                    })
                } else {
                    None
                }
            } else {
                None
            };
            return (out, count, info);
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
                if need_match_vars || re.captures_len() > 1 {
                    let amp_vars = if need_match_vars {
                        Some((
                            text[..s].to_owned(),
                            text[s..e].to_owned(),
                            text[e..].to_owned(),
                        ))
                    } else {
                        None
                    };
                    let captures = if re.captures_len() > 1 {
                        rx.find_from(text, s)
                            .map(|m| {
                                m.captures
                                    .iter()
                                    .map(|c| c.map(|(cs, ce)| text[cs..ce].to_owned()))
                                    .collect()
                            })
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    Some(MatchInfo { amp_vars, captures })
                } else {
                    None
                }
            } else {
                None
            };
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
        if need_match_vars || !m.captures.is_empty() {
            let amp_vars = if need_match_vars {
                Some((
                    text[..m.full_span.0].to_owned(),
                    text[m.full_span.0..m.full_span.1].to_owned(),
                    text[m.full_span.1..].to_owned(),
                ))
            } else {
                None
            };
            let captures = if !m.captures.is_empty() {
                m.captures
                    .iter()
                    .map(|c| c.map(|(cs, ce)| text[cs..ce].to_owned()))
                    .collect()
            } else {
                Vec::new()
            };
            Some(MatchInfo { amp_vars, captures })
        } else {
            None
        }
    });
    (out, count, info)
}

#[inline(always)]
fn fast_val_as_i48(v: Value, heap: &Heap) -> Option<i64> {
    if let Some(i) = v.as_inline_int() {
        return Some(i);
    }
    if v.is_undef() || v.is_false_singleton() {
        return Some(0);
    }
    let bytes_opt: Option<&[u8]>;
    let sbuf: [u8; 6];
    if let Some((b, l)) = v.as_small_str() {
        sbuf = b;
        bytes_opt = Some(&sbuf[..l]);
    } else if let Some(id) = v.as_heap() {
        bytes_opt = match heap.get(id) {
            Some(HeapObj::Str(s)) => Some(s.as_bytes()),
            _ => None,
        };
    } else {
        return None;
    }
    let bytes = bytes_opt?;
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
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (b - b'0') as i64;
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
