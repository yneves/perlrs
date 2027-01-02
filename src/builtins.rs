use std::collections::{HashMap, HashSet};
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::net::{Ipv4Addr, Shutdown, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::Path;

use perlrs_sys::sysops::{
    CommandSpawnRequest, FileOpenOptions, GrQuery, HostQuery, IoctlArg, IpcOutput, MsgOp, NetQuery,
    ProtoQuery, PwQuery, SemOp, ServQuery, ShmOp, StdioMode, SysOps,
};

use crate::bytecode::{BuiltinId, Context};
use crate::gc::{GcId, HeapObj, IoInner, IoObj, SysOpsIoHost};
use crate::intern::SymId;
use crate::value::Value;
use crate::vm::{Vm, VmResult};

const EXT_PENDING_SOCKETS: &str = "builtins.pending_sockets";
const EXT_LAST_STAT: &str = "builtins.last_stat";
const EXT_EACH_HASH_KEYS: &str = "builtins.each_hash_keys";
const EXT_TIED_EACH_LAST_KEY: &str = "builtins.tied_each_last_key";
const EXT_PER_FH_WRITE_STATE: &str = "builtins.per_fh_write_state";
const EXT_LAST_AUTO_WRITE_FMT: &str = "builtins.last_auto_write_fmt";
const EXT_LAST_AUTO_WRITE_TOP: &str = "builtins.last_auto_write_top";

#[derive(Clone, Debug)]
#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct PendingSocket {
    domain: i32,
    ty: i32,
    opts: Vec<(i32, i32, i32)>,
}

#[derive(Clone, Default)]
struct LastStatCache {
    valid: bool,
    has_stat_type: bool,
    was_lstat: bool,
    errno: i32,
    fields: [i64; 13],
    last_path: Option<String>,
    last_io_id: Option<GcId>,
    last_overloaded_obj: Option<Value>,
}

#[inline(never)]
pub fn set_os_errno(vm: &mut Vm, errno: i32) {
    let msg = if errno == 0 {
        String::new()
    } else {
        crate::platform::os_strerror(errno)
    };
    let dv = vm.heap.alloc(HeapObj::DualVar(Box::new(crate::gc::DualVarData {
        num: errno as f64,
        iv: Some(errno as i64),
        str_val: msg,
    })));
    let v = Value::from_heap(dv);
    vm.set_global_scalar(SymId::MAIN, SymId::OS_ERR, v);
    vm.heap.release(v);
}

#[inline(never)]
pub fn raw_bytes_to_perl_str(bytes: &[u8]) -> String {
    if bytes.is_ascii() {
        // SAFETY: All bytes are valid 7-bit ASCII (hence valid UTF-8).
        return unsafe { String::from_utf8_unchecked(bytes.to_vec()) };
    }
    let exact_len = bytes
        .len()
        .saturating_add(bytes.iter().filter(|&&b| b >= 0x80).count());
    let mut out = String::with_capacity(exact_len);
    for &b in bytes {
        out.push(b as char);
    }
    out
}

#[inline(never)]
pub fn latin1_utf8_into_raw(bytes: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(bytes.len());
    let mut i = 0usize;
    let len = bytes.len();
    while i < len {
        let start = i;
        // SWAR 8-byte ASCII run scanner: skips 8 ASCII bytes per cycle (~20x faster than scalar).
        while i + 8 <= len {
            let word = u64::from_ne_bytes([
                bytes[i],
                bytes[i + 1],
                bytes[i + 2],
                bytes[i + 3],
                bytes[i + 4],
                bytes[i + 5],
                bytes[i + 6],
                bytes[i + 7],
            ]);
            if (word & 0x8080_8080_8080_8080) != 0 {
                break;
            }
            i += 8;
        }
        while i < len && bytes[i] < 0x80 {
            i += 1;
        }
        if i > start {
            out.extend_from_slice(&bytes[start..i]);
        }
        if i + 1 < len {
            // Caller verified no UTF-8 leading byte >= 0xC4, so non-ASCII sequences are
            // 2-byte U+0080..U+00FF (0xC2/0xC3 followed by 0x80..0xBF).
            let b0 = bytes[i];
            let b1 = bytes[i + 1];
            out.push(((b0 & 0x03) << 6) | (b1 & 0x3F));
            i += 2;
        } else if i < len {
            out.push(bytes[i]);
            i += 1;
        }
    }
}

const EXT_UTF8_PREFIX: &str = "\u{10FFFE}\u{10FFFF}\u{10FFFE}";
const EXT_UTF8_SUFFIX: char = '\u{10FFFF}';

#[inline(never)]
pub fn parse_ext_utf8_sentinel(s: &str) -> Option<(u64, usize)> {
    let rest = s.strip_prefix(EXT_UTF8_PREFIX)?;
    let end = rest.find(EXT_UTF8_SUFFIX)?;
    let hex_part = &rest[..end];
    if hex_part.is_empty() || hex_part.len() > 16 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let cp = u64::from_str_radix(hex_part, 16).ok()?;
    if cp <= 0x10FFFF && !(0xD800..=0xDFFF).contains(&cp) {
        return None;
    }
    Some((cp, EXT_UTF8_PREFIX.len() + end + EXT_UTF8_SUFFIX.len_utf8()))
}

#[inline(never)]
pub fn perl_str_char_len(s: &str) -> usize {
    if !s.contains(EXT_UTF8_PREFIX) {
        return s.chars().count();
    }
    let mut count = 0usize;
    let mut rest = s;
    while !rest.is_empty() {
        if let Some((_, byte_len)) = parse_ext_utf8_sentinel(rest) {
            count += 1;
            rest = &rest[byte_len..];
        } else if let Some(ch) = rest.chars().next() {
            count += 1;
            rest = &rest[ch.len_utf8()..];
        } else {
            break;
        }
    }
    count
}

#[cold]
#[inline(never)]
pub fn perl_char_byte_offset(s: &str, char_idx: usize) -> usize {
    if !s.contains(EXT_UTF8_PREFIX) {
        return s.char_indices().nth(char_idx).map(|(b, _)| b).unwrap_or(s.len());
    }
    let mut count = 0usize;
    let mut offset = 0usize;
    while offset < s.len() && count < char_idx {
        let rest = &s[offset..];
        if let Some((_, byte_len)) = parse_ext_utf8_sentinel(rest) {
            offset += byte_len;
        } else if let Some(ch) = rest.chars().next() {
            offset += ch.len_utf8();
        } else {
            break;
        }
        count += 1;
    }
    offset
}

#[inline(never)]
pub fn perl_str_to_raw_bytes(s: &str, is_utf8: bool) -> Vec<u8> {
    if s.contains(EXT_UTF8_PREFIX) {
        return decode_extended_utf8_sentinels(s);
    }
    if is_utf8 || s.is_ascii() {
        return s.as_bytes().to_vec();
    }
    let bytes = s.as_bytes();
    if bytes.iter().any(|&b| b >= 0xC4) {
        bytes.to_vec()
    } else {
        let mut out = Vec::with_capacity(bytes.len());
        latin1_utf8_into_raw(bytes, &mut out);
        out
    }
}

#[cold]
#[inline(never)]
fn encode_perl_ext_utf8(cp: u64, out: &mut Vec<u8>) {
    if cp < 0x80 {
        out.push(cp as u8);
    } else if cp < 0x800 {
        out.push((0xC0 | (cp >> 6)) as u8);
        out.push((0x80 | (cp & 0x3F)) as u8);
    } else if cp < 0x10000 {
        out.push((0xE0 | (cp >> 12)) as u8);
        out.push((0x80 | ((cp >> 6) & 0x3F)) as u8);
        out.push((0x80 | (cp & 0x3F)) as u8);
    } else if cp < 0x200000 {
        out.push((0xF0 | (cp >> 18)) as u8);
        out.push((0x80 | ((cp >> 12) & 0x3F)) as u8);
        out.push((0x80 | ((cp >> 6) & 0x3F)) as u8);
        out.push((0x80 | (cp & 0x3F)) as u8);
    } else if cp < 0x4000000 {
        out.push((0xF8 | (cp >> 24)) as u8);
        out.push((0x80 | ((cp >> 18) & 0x3F)) as u8);
        out.push((0x80 | ((cp >> 12) & 0x3F)) as u8);
        out.push((0x80 | ((cp >> 6) & 0x3F)) as u8);
        out.push((0x80 | (cp & 0x3F)) as u8);
    } else if cp < 0x80000000 {
        out.push((0xFC | (cp >> 30)) as u8);
        out.push((0x80 | ((cp >> 24) & 0x3F)) as u8);
        out.push((0x80 | ((cp >> 18) & 0x3F)) as u8);
        out.push((0x80 | ((cp >> 12) & 0x3F)) as u8);
        out.push((0x80 | ((cp >> 6) & 0x3F)) as u8);
        out.push((0x80 | (cp & 0x3F)) as u8);
    } else if cp < 0x10_0000_0000 {
        out.push(0xFE);
        for shift in [30u32, 24, 18, 12, 6, 0] {
            out.push((0x80 | ((cp >> shift) & 0x3F)) as u8);
        }
    } else {
        out.push(0xFF);
        for shift in [66u32, 60, 54, 48, 42, 36, 30, 24, 18, 12, 6, 0] {
            let chunk = if shift >= 64 { 0 } else { (cp >> shift) & 0x3F };
            out.push((0x80 | chunk) as u8);
        }
    }
}

#[cold]
#[inline(never)]
fn decode_extended_utf8_sentinels(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find(EXT_UTF8_PREFIX) {
        out.extend_from_slice(&rest.as_bytes()[..pos]);
        let at_prefix = &rest[pos..];
        if let Some((cp, byte_len)) = parse_ext_utf8_sentinel(at_prefix) {
            if (cp & 0xFF00_0000_0000_0000) == 0xFF00_0000_0000_0000 {
                out.push((cp & 0xFF) as u8);
            } else {
                encode_perl_ext_utf8(cp, &mut out);
            }
            rest = &at_prefix[byte_len..];
            continue;
        }
        out.extend_from_slice(EXT_UTF8_PREFIX.as_bytes());
        rest = &at_prefix[EXT_UTF8_PREFIX.len()..];
    }
    out.extend_from_slice(rest.as_bytes());
    out
}

#[inline(never)]
pub fn resolve_io_id_ext(vm: &Vm, v: Value) -> Option<GcId> {
    if let Some(id) = vm.resolve_io_id(v) {
        return Some(id);
    }
    if let Some((b, l)) = v.as_small_str() {
        let name = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
        if let Some(id) = resolve_io_from_glob_name_scalar_cold(vm, name) {
            return Some(id);
        }
    }
    let gid = v.as_ref_target(&vm.heap).or_else(|| v.as_heap())?;
    match vm.heap.get(gid)? {
        HeapObj::Io(_) => Some(gid),
        HeapObj::Glob(g) => g.io.or_else(|| {
            let sc_id = g.scalar?;
            resolve_io_from_scalar_cell_cold(vm, sc_id)
        }),
        HeapObj::ScalarCell(inner) => resolve_io_id_ext(vm, *inner),
        HeapObj::Str(name) => resolve_io_from_glob_name_scalar_cold(vm, name),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn resolve_io_from_scalar_cell_cold(vm: &Vm, sc_id: GcId) -> Option<GcId> {
    match vm.heap.get(sc_id)? {
        HeapObj::Glob(g2) => g2.io,
        HeapObj::Io(_) => Some(sc_id),
        HeapObj::ScalarCell(inner) => {
            let tid = inner.as_ref_target(&vm.heap).or_else(|| inner.as_heap())?;
            match vm.heap.get(tid)? {
                HeapObj::Io(_) => Some(tid),
                HeapObj::Glob(g2) => g2.io,
                _ => None,
            }
        }
        _ => None,
    }
}

#[inline(never)]
fn resolve_io_from_glob_name_scalar_cold(vm: &Vm, raw: &str) -> Option<GcId> {
    let clean = raw.strip_prefix('*').unwrap_or(raw);
    if clean.is_empty() {
        return None;
    }
    let ctrl_norm: Option<String> = if clean.len() == 1 && clean.as_bytes()[0] < 0x20 {
        let ch = (clean.as_bytes()[0] + b'@') as char;
        Some(format!("^{}", ch))
    } else {
        None
    };
    let eff_clean = ctrl_norm.as_deref().unwrap_or(clean);
    let (pkg_opt, sym) = if let Some((p, s)) = eff_clean.rsplit_once("::") {
        let psym = if p.is_empty() {
            SymId::MAIN
        } else {
            vm.interner.get(p)?
        };
        (Some(psym), vm.interner.get(s)?)
    } else {
        (None, vm.interner.get(eff_clean)?)
    };
    let pkgs: [SymId; 2] = match pkg_opt {
        Some(p) => [p, p],
        None => [vm.current_package(), SymId::MAIN],
    };
    for p in pkgs {
        if let Some(&gid) = vm.stashes.get(&(p, sym)) {
            if let Some(HeapObj::Glob(g)) = vm.heap.get(gid) {
                if let Some(io_id) = g.io {
                    return Some(io_id);
                }
                if let Some(sc_id) = g.scalar {
                    if let Some(io_id) = resolve_io_from_scalar_cell_cold(vm, sc_id) {
                        return Some(io_id);
                    }
                }
            }
        }
    }
    None
}

#[inline(never)]
fn extract_glob_gc_id(vm: &Vm, v: Value) -> Option<GcId> {
    let id = v.as_heap()?;
    match vm.heap.get(id) {
        Some(HeapObj::Glob(_)) => Some(id),
        Some(HeapObj::Ref(tid) | HeapObj::WeakRef(tid, _)) => match vm.heap.get(*tid) {
            Some(HeapObj::Glob(_)) => Some(*tid),
            _ => None,
        },
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn set_glob_obj_io(vm: &mut Vm, gid: GcId, io_id: GcId) {
    vm.heap.retain_id(io_id);
    let old = if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(gid) {
        g.io.replace(io_id)
    } else {
        None
    };
    if let Some(o) = old {
        vm.heap.release_id(o);
    }
}

#[cold]
#[inline(never)]
fn try_warn_to_redirected_stderr(vm: &mut Vm, msg: &str) -> VmResult<bool> {
    if vm.capture_stderr.is_some() {
        return Ok(false);
    }
    if vm.has_sig_handlers && !vm.in_warn_handler {
        let has_warn_sig = if let Some(HeapObj::Hash(m)) = vm.heap.get(vm.sig_hash_id) {
            m.get_str("__WARN__").is_some_and(|cb| {
                if !cb.is_defined(&vm.heap) {
                    return false;
                }
                if cb
                    .as_heap()
                    .and_then(|id| vm.heap.get(id))
                    .is_some_and(|o| matches!(o, HeapObj::Closure { .. }))
                {
                    return true;
                }
                let s = cb.to_perl_string(&vm.heap, &vm.interner);
                !s.is_empty() && s != "DEFAULT" && s != "IGNORE"
            })
        } else {
            false
        };
        if has_warn_sig {
            return Ok(false);
        }
    }
    let Some(&gid) = vm.stashes.get(&(SymId::MAIN, SymId::STDERR)) else {
        return Ok(false);
    };
    let Some(io_id) = (match vm.heap.get(gid) {
        Some(HeapObj::Glob(g)) => g.io,
        _ => None,
    }) else {
        return Ok(false);
    };
    if vm.tied_handles.contains_key(&io_id) {
        return Ok(false);
    }
    let is_redirected = match vm.heap.get(io_id) {
        Some(HeapObj::Io(io)) => !matches!(io.inner, IoInner::Stderr | IoInner::Closed),
        _ => false,
    };
    if !is_redirected {
        return Ok(false);
    }
    vm.write_to_handle(Some(Value::from_heap(io_id)), msg.as_bytes())?;
    Ok(true)
}

#[inline(never)]
fn alloc_anon_glob_ref_at(vm: &mut Vm, io_id: GcId, arg_idx: Option<usize>) -> Value {
    let (pkg, name) = if let Some(idx) = arg_idx {
        if let Some(vname) = infer_fh_arg_var_name(vm, idx) {
            if let Some(rest) = vname.strip_prefix('$') {
                if let Some(pos) = rest.rfind("::") {
                    let p = &rest[..pos];
                    let n = format!("${}", &rest[pos + 2..]);
                    let psym = if p.is_empty() {
                        SymId::MAIN
                    } else {
                        vm.interner.intern(p)
                    };
                    (psym, vm.interner.intern(&n))
                } else {
                    (vm.current_package(), vm.interner.intern(&vname))
                }
            } else {
                (vm.current_package(), vm.interner.intern(&vname))
            }
        } else {
            static ANON_GLOB_SEQ: crate::platform::PortableAtomicU64 =
                crate::platform::PortableAtomicU64::new(0);
            let n = ANON_GLOB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            (SymId::MAIN, vm.interner.intern(&format!("_GEN_{}", n)))
        }
    } else {
        static ANON_GLOB_SEQ: crate::platform::PortableAtomicU64 =
            crate::platform::PortableAtomicU64::new(0);
        let n = ANON_GLOB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (SymId::MAIN, vm.interner.intern(&format!("_GEN_{}", n)))
    };
    vm.heap.retain_id(io_id);
    let gid = vm.heap.alloc(HeapObj::Glob(Box::new(crate::gc::GlobObj {
        package: pkg,
        name,
        io: Some(io_id),
        ..Default::default()
    })));
    let rv = vm.heap.alloc_ref(gid);
    vm.heap.release_id(gid);
    rv
}

#[cold]
#[inline(never)]
fn alloc_anon_glob_ref(vm: &mut Vm, io_id: GcId) -> Value {
    alloc_anon_glob_ref_at(vm, io_id, None)
}

#[derive(Clone, Copy)]
enum CallerFhSlot {
    LocalReg(usize, u16),
    GlobalScalar(SymId, SymId),
}

#[cold]
#[inline(never)]
fn resolve_caller_fh_var_slot(vm: &Vm, arg_idx: usize) -> Option<CallerFhSlot> {
    use crate::bytecode::{GlobalSigil, Op};
    let frame = vm.frames.last()?;
    let sub = vm.subs.get(frame.func_id as usize)?;
    let call_ip = frame.ip.saturating_sub(1).min(sub.ops.len());
    let scan_start = call_ip.saturating_sub(32);
    let mut clear_ip = scan_start;
    for k in (scan_start..call_ip).rev() {
        if matches!(sub.ops[k], Op::ClearList) {
            clear_ip = k + 1;
            break;
        }
    }
    let mut push_count = 0usize;
    let mut target_push_ip = None;
    let mut src_reg = None;
    for k in clear_ip..call_ip {
        match sub.ops[k] {
            Op::PushList { src } => {
                if push_count == arg_idx {
                    target_push_ip = Some(k);
                    src_reg = Some(src);
                    break;
                }
                push_count += 1;
            }
            Op::PushListFlatten { .. } => return None,
            _ => {}
        }
    }
    let push_ip = target_push_ip?;
    let mut reg = src_reg?;
    let back_start = push_ip.saturating_sub(8);
    for k in (back_start..push_ip).rev() {
        match sub.ops[k] {
            Op::GetGlobalContainer { dst, sigil: GlobalSigil::Scalar, pkg, name }
            | Op::LoadGlobal { dst, sigil: GlobalSigil::Scalar, pkg, name }
                if dst == reg =>
            {
                return Some(CallerFhSlot::GlobalScalar(pkg, name));
            }
            Op::Move { dst, src } | Op::LoadCell { dst, cell: src } if dst == reg => {
                reg = src;
            }
            _ => {}
        }
    }
    if let Some(names) = sub.local_var_names.as_deref() {
        if names.iter().any(|(r, _)| *r == reg) {
            return Some(CallerFhSlot::LocalReg(frame.base_reg, reg));
        }
    }
    None
}

#[cold]
#[inline(never)]
fn store_caller_fh_var_slot(vm: &mut Vm, slot: CallerFhSlot, rv: Value) {
    match slot {
        CallerFhSlot::LocalReg(base, reg) => {
            let idx = base + reg as usize;
            if let Some(&cur) = vm.regs.get(idx) {
                if let Some(cid) = cur
                    .as_heap()
                    .filter(|&id| matches!(vm.heap.get(id), Some(HeapObj::ScalarCell(_))))
                {
                    if vm.heap.cell_get(cid).is_undef() && !vm.is_readonly(cid) {
                        vm.heap.cell_set(cid, rv);
                    }
                    vm.heap.release(rv);
                    return;
                }
                if cur.is_undef() {
                    vm.set_reg_owned(base, reg, rv);
                    return;
                }
            }
            vm.heap.release(rv);
        }
        CallerFhSlot::GlobalScalar(pkg, name) => {
            if vm.get_global_scalar(pkg, name).is_undef()
                && vm.check_stash_new_glob_allowed(pkg, name).is_ok()
            {
                let cid = vm.ensure_global_scalar_cell(pkg, name);
                if !vm.is_readonly(cid) && !vm.tied_scalars.contains_live(cid, &vm.heap) {
                    vm.set_global_scalar(pkg, name, rv);
                }
            }
            vm.heap.release(rv);
        }
    }
}

#[inline(never)]
pub fn store_fh_arg(vm: &mut Vm, fh_arg: Value, io_id: GcId) -> VmResult<()> {
    store_fh_arg_at(vm, fh_arg, io_id, 0)
}

#[inline(never)]
fn store_fh_arg_at(vm: &mut Vm, fh_arg: Value, io_id: GcId, arg_idx: usize) -> VmResult<()> {
    if fh_arg.is_undef() {
        if let Some(slot) = resolve_caller_fh_var_slot(vm, arg_idx) {
            let rv = alloc_anon_glob_ref_at(vm, io_id, Some(arg_idx));
            store_caller_fh_var_slot(vm, slot, rv);
        }
        return Ok(());
    }
    if let Some((b, l)) = fh_arg.as_small_str() {
        let name = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
        let (pkg, sym) = split_pkg_sym_checked(vm, name)?;
        vm.check_stash_new_glob_allowed(pkg, sym)?;
        vm.set_glob_io(pkg, sym, io_id);
        return Ok(());
    }
    if let Some(id) = fh_arg.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::ScalarCell(inner)) => {
                let inner = *inner;
                if let Some(gid) = extract_glob_gc_id(vm, inner) {
                    set_glob_obj_io(vm, gid, io_id);
                    return Ok(());
                }
                let sym_name = if inner.is_defined(&vm.heap)
                    && inner.as_ref_target(&vm.heap).is_none()
                    && !matches!(
                        inner.as_heap().and_then(|hid| vm.heap.get(hid)),
                        Some(HeapObj::Io(_) | HeapObj::Glob(_))
                    )
                {
                    let s = inner.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    if !s.is_empty() { Some(s) } else { None }
                } else {
                    None
                };
                if let Some(name) = sym_name {
                    let (pkg, sym) = split_pkg_sym_checked(vm, &name)?;
                    vm.check_stash_new_glob_allowed(pkg, sym)?;
                    vm.set_glob_io(pkg, sym, io_id);
                } else {
                    if vm.is_readonly(id) {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    let rv = alloc_anon_glob_ref_at(vm, io_id, Some(arg_idx));
                    vm.heap.cell_set(id, rv);
                    vm.heap.release(rv);
                }
            }
            Some(HeapObj::Ref(tid)) => {
                let tid = *tid;
                match vm.heap.get(tid) {
                    Some(HeapObj::ScalarCell(inner)) => {
                        let inner = *inner;
                        if let Some(gid) = extract_glob_gc_id(vm, inner) {
                            set_glob_obj_io(vm, gid, io_id);
                            return Ok(());
                        }
                        let sym_name = if inner.is_defined(&vm.heap)
                            && inner.as_ref_target(&vm.heap).is_none()
                            && !matches!(
                                inner.as_heap().and_then(|hid| vm.heap.get(hid)),
                                Some(HeapObj::Io(_) | HeapObj::Glob(_))
                            )
                        {
                            let s = inner.to_perl_string(&vm.heap, &vm.interner).into_owned();
                            if !s.is_empty() { Some(s) } else { None }
                        } else {
                            None
                        };
                        if let Some(name) = sym_name {
                            let (pkg, sym) = split_pkg_sym_checked(vm, &name)?;
                            vm.check_stash_new_glob_allowed(pkg, sym)?;
                            vm.set_glob_io(pkg, sym, io_id);
                        } else {
                            if vm.is_readonly(tid) {
                                return Err(vm.err_at("Modification of a read-only value attempted"));
                            }
                            let rv = alloc_anon_glob_ref_at(vm, io_id, Some(arg_idx));
                            vm.heap.cell_set(tid, rv);
                            vm.heap.release(rv);
                        }
                    }
                    Some(HeapObj::LvalueElem { .. }) => {
                        let rv = alloc_anon_glob_ref(vm, io_id);
                        let res = write_lvalue_slot(vm, Value::from_heap(tid), rv);
                        vm.heap.release(rv);
                        res?;
                    }
                    Some(HeapObj::Glob(g)) => {
                        let (p, n) = (g.package, g.name);
                        vm.check_stash_new_glob_allowed(p, n)?;
                        vm.set_glob_io(p, n, io_id);
                    }
                    _ => {}
                }
            }
            Some(HeapObj::LvalueElem { .. }) => {
                let rv = alloc_anon_glob_ref(vm, io_id);
                let res = write_lvalue_slot(vm, fh_arg, rv);
                vm.heap.release(rv);
                res?;
            }
            Some(HeapObj::Glob(g)) => {
                let (p, n) = (g.package, g.name);
                vm.check_stash_new_glob_allowed(p, n)?;
                vm.set_glob_io(p, n, io_id);
            }
            Some(HeapObj::Str(name)) => {
                let name = name.clone();
                let (pkg, sym) = split_pkg_sym_checked(vm, &name)?;
                vm.check_stash_new_glob_allowed(pkg, sym)?;
                vm.set_glob_io(pkg, sym, io_id);
            }
            _ => {}
        }
    }
    Ok(())
}

fn split_pkg_sym_checked(vm: &mut Vm, name: &str) -> VmResult<(SymId, SymId)> {
    let cur_pkg = vm.current_package();
    vm.split_symref_name(name, cur_pkg)
}

#[cold]
#[inline(never)]
fn split_pkg_sym(vm: &mut Vm, name: &str) -> (SymId, SymId) {
    let cur_pkg = vm.current_package();
    vm.split_symref_name_unchecked(name, cur_pkg)
}

#[inline(never)]
fn store_scalar_arg(vm: &mut Vm, dst: Value, val: Value) -> VmResult<()> {
    if let Some(target) = dst.as_ref_target(&vm.heap) {
        if matches!(
            vm.heap.get(target),
            Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
        ) {
            return vm.write_lvalue_target(Value::from_heap(target), val);
        }
    }
    if let Some(id) = dst.as_heap() {
        if matches!(
            vm.heap.get(id),
            Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
        ) {
            return vm.write_lvalue_target(Value::from_heap(id), val);
        }
    }
    Err(vm.err_at("Modification of a read-only value attempted"))
}

#[inline(never)]
fn read_scalar_arg(vm: &Vm, src: Value) -> Value {
    if let Some(id) = src.as_heap() {
        if let Some(HeapObj::ScalarCell(inner)) = vm.heap.get(id) {
            return *inner;
        }
    }
    src
}

#[inline(never)]
fn maybe_taint_result(vm: &mut Vm, res: Value, args: &[Value]) -> Value {
    if vm.taint_mode != 0 && res.is_defined(&vm.heap) {
        maybe_taint_result_cold(vm, res, args)
    } else {
        res
    }
}

#[cold]
#[inline(never)]
fn maybe_taint_result_cold(vm: &mut Vm, res: Value, args: &[Value]) -> Value {
    if args.iter().any(|&a| vm.is_value_tainted(a)) && !vm.is_value_tainted(res) {
        let tv = vm.taint_value(res);
        if res.is_heap() {
            vm.heap.release(res);
        }
        tv
    } else {
        res
    }
}

#[inline(never)]
fn read_lvalue_arg_maybe_tied(vm: &mut Vm, arg: Value) -> VmResult<(Value, bool)> {
    if let Some(id) = arg.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::ScalarCell(_)) => {
                let v = vm.read_cell_maybe_tied(id)?;
                return Ok((v, true));
            }
            Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }) => {
                let v = vm.deref_lvalue_owned(arg)?;
                if let Some(cid) = v.as_heap() {
                    if matches!(vm.heap.get(cid), Some(HeapObj::ScalarCell(_))) {
                        let tv = vm.read_cell_maybe_tied(cid)?;
                        vm.heap.release(v);
                        return Ok((tv, true));
                    }
                }
                return Ok((v, true));
            }
            _ => {}
        }
    }
    Ok((arg, false))
}

#[inline(never)]
fn store_lvalue_arg_maybe_tied(vm: &mut Vm, dst: Value, val: Value) -> VmResult<()> {
    if let Some(id) = dst.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::ScalarCell(_)) => return vm.write_cell_maybe_tied(id, val),
            Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }) => {
                return vm.write_lvalue_target(dst, val);
            }
            _ => {}
        }
    }
    if let Some(target) = dst.as_ref_target(&vm.heap) {
        if matches!(vm.heap.get(target), Some(HeapObj::ScalarCell(_))) {
            return vm.write_cell_maybe_tied(target, val);
        }
    }
    Err(vm.err_at("Modification of a read-only value attempted"))
}

#[inline(never)]
fn read_lvalue_slot_maybe_tied(vm: &mut Vm, arg: Value) -> VmResult<(Value, bool)> {
    if let Some(id) = arg.as_heap() {
        if vm.heap.blessed(id).is_none() {
            if let Some(HeapObj::Ref(tid)) = vm.heap.get(id) {
                let tid = *tid;
                if matches!(
                    vm.heap.get(tid),
                    Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
                ) {
                    return read_lvalue_arg_maybe_tied(vm, Value::from_heap(tid));
                }
            }
        }
    }
    read_lvalue_arg_maybe_tied(vm, arg)
}

#[inline(never)]
fn write_lvalue_slot_maybe_tied(vm: &mut Vm, dst: Value, val: Value) -> VmResult<()> {
    if let Some(id) = dst.as_heap() {
        if vm.heap.blessed(id).is_none() {
            if let Some(HeapObj::Ref(tid)) = vm.heap.get(id) {
                let tid = *tid;
                if matches!(
                    vm.heap.get(tid),
                    Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
                ) {
                    return store_lvalue_arg_maybe_tied(vm, Value::from_heap(tid), val);
                }
            }
        }
    }
    store_lvalue_arg_maybe_tied(vm, dst, val)
}

#[cold]
#[inline(never)]
fn infer_uninit_print_arg_name(vm: &Vm, arg_idx: usize) -> Option<String> {
    use crate::bytecode::{GlobalSigil, Op};
    let frame = vm.frames.last()?;
    let sub = vm.subs.get(frame.func_id as usize)?;
    let call_ip = frame.ip.saturating_sub(1).min(sub.ops.len());
    let scan_start = call_ip.saturating_sub(32);
    let mut clear_ip = scan_start;
    for k in (scan_start..call_ip).rev() {
        if matches!(sub.ops[k], Op::ClearList) {
            clear_ip = k + 1;
            break;
        }
    }
    let mut push_count = 0usize;
    let mut target_push_ip = None;
    let mut src_reg = None;
    for k in clear_ip..call_ip {
        match sub.ops[k] {
            Op::PushList { src } => {
                if push_count == arg_idx {
                    target_push_ip = Some(k);
                    src_reg = Some(src);
                    break;
                }
                push_count += 1;
            }
            Op::PushListFlatten { .. } => return None,
            _ => {}
        }
    }
    let push_ip = target_push_ip?;
    let mut reg = src_reg?;
    let back_start = push_ip.saturating_sub(8);
    for k in (back_start..push_ip).rev() {
        match sub.ops[k] {
            Op::LoadGlobal { dst, sigil: GlobalSigil::Scalar, pkg, name } if dst == reg => {
                let n = vm.interner.resolve(name);
                if pkg == SymId::MAIN || pkg == frame.package {
                    return Some(format!("${}", n));
                }
                return Some(format!("${}::{}", vm.interner.resolve(pkg), n));
            }
            Op::Move { dst, src } if dst == reg => {
                reg = src;
            }
            Op::LoadCell { dst, cell } if dst == reg => {
                reg = cell;
            }
            Op::IndexGet { dst, target, key, is_hash: true } if dst == reg => {
                let vname = sub
                    .local_var_names
                    .as_deref()
                    .and_then(|v| v.iter().rev().find(|(r, _)| *r == target))
                    .map(|(_, n)| n.as_str())?;
                let kv = vm.regs.get(frame.base_reg + key as usize).copied().unwrap_or(Value::UNDEF);
                let ks = kv.to_perl_string(&vm.heap, &vm.interner);
                return Some(format!("${}{{\"{}\"}}", vname, ks));
            }
            _ => {}
        }
    }
    if let Some(names) = sub.local_var_names.as_deref() {
        if let Some((_, n)) = names.iter().rev().find(|(r, _)| *r == reg) {
            return Some(format!("${}", n));
        }
    }
    None
}

#[inline(never)]
fn find_method_on_obj(vm: &mut Vm, obj: Value, method: SymId) -> Option<Value> {
    let tid = obj.as_blessable_or_target(&vm.heap)?;
    let pkg = vm.heap.blessed(tid)?;
    let mro = vm.linear_isa(pkg);
    for cls in mro {
        if let Some(mval) = vm.find_sub_in_pkg(cls, method) {
            return Some(mval);
        }
    }
    vm.find_sub_in_pkg(SymId::UNIVERSAL, method)
}

#[inline(never)]
pub fn call_tied_method_opt(
    vm: &mut Vm,
    tie_obj: Value,
    method: SymId,
    extra: &[Value],
    ctx: Context,
) -> Option<VmResult<Value>> {
    let eff_obj = tie_obj.deref_cell(&vm.heap);
    if !eff_obj.is_defined(&vm.heap) {
        let mname = vm.interner.resolve(method);
        if mname == "UNTIE" {
            return None;
        }
        return Some(Err(vm.err_at(&format!(
            "Can't call method \"{}\" on an undefined value",
            mname
        ))));
    }
    if eff_obj.as_ref_target(&vm.heap).is_some()
        && eff_obj
            .as_blessable_or_target(&vm.heap)
            .and_then(|id| vm.heap.blessed(id))
            .is_none()
    {
        let mname = vm.interner.resolve(method);
        if mname == "UNTIE" || mname == "DESTROY" {
            return None;
        }
        return Some(Err(vm.err_at(&format!(
            "Can't call method \"{}\" on unblessed reference",
            mname
        ))));
    }
    let mval = find_method_on_obj(vm, eff_obj, method)?;
    let mut call_args = Vec::with_capacity(1 + extra.len());
    vm.heap.retain(eff_obj);
    call_args.push(eff_obj);
    for &a in extra {
        vm.heap.retain(a);
        call_args.push(a);
    }
    if ctx == Context::List {
        Some(vm.call_value(mval, call_args, ctx))
    } else {
        let saved_list = std::mem::take(&mut vm.list_buf);
        let saved_lw = vm.list_written;
        vm.list_written = false;
        let res = vm.call_value(mval, call_args, ctx);
        for v in vm.list_buf.drain(..) {
            vm.heap.release(v);
        }
        vm.list_buf = saved_list;
        vm.list_written = saved_lw;
        Some(res)
    }
}

#[inline(never)]
fn read_lvalue_slot(vm: &Vm, v: Value) -> Value {
    let Some(mut id) = v.as_heap() else {
        return v;
    };
    if vm.heap.blessed(id).is_none() {
        if let Some(HeapObj::Ref(tid)) = vm.heap.get(id) {
            if matches!(
                vm.heap.get(*tid),
                Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
            ) {
                id = *tid;
            }
        }
    }
    match vm.heap.get(id) {
        Some(HeapObj::ScalarCell(inner)) => *inner,
        Some(HeapObj::LvalueElem { container, key, is_hash }) => {
            let container = *container;
            let key = *key;
            let is_hash = *is_hash;
            if !is_hash {
                if let Some(HeapObj::ScalarCell(inner)) = vm.heap.get(container) {
                    return *inner;
                }
                if let Some(HeapObj::Ref(tid)) = vm.heap.get(container) {
                    if let Some(HeapObj::ScalarCell(inner)) = vm.heap.get(*tid) {
                        return *inner;
                    }
                }
            }
            if is_hash {
                let elem = if key.is_small_str() {
                    match vm.heap.get(container) {
                        Some(HeapObj::Hash(m)) => m.get_by_val(key, "").unwrap_or(Value::UNDEF),
                        _ => Value::UNDEF,
                    }
                } else {
                    let ks = key.to_perl_string(&vm.heap, &vm.interner);
                    match vm.heap.get(container) {
                        Some(HeapObj::Hash(m)) => m.get_str(&ks).unwrap_or(Value::UNDEF),
                        _ => Value::UNDEF,
                    }
                };
                if elem != v && elem.as_heap().is_some_and(|eid| {
                    matches!(vm.heap.get(eid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. }))
                }) {
                    read_lvalue_slot(vm, elem)
                } else {
                    elem
                }
            } else {
                let mut idx = key.to_i64(&vm.heap);
                let elem = match vm.heap.get(container) {
                    Some(HeapObj::Array(arr)) => {
                        if idx < 0 {
                            idx += arr.len() as i64;
                        }
                        if idx >= 0 {
                            arr.get(idx as usize).copied().unwrap_or(Value::UNDEF)
                        } else {
                            Value::UNDEF
                        }
                    }
                    _ => Value::UNDEF,
                };
                if elem != v && elem.as_heap().is_some_and(|eid| {
                    matches!(vm.heap.get(eid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. }))
                }) {
                    read_lvalue_slot(vm, elem)
                } else {
                    elem
                }
            }
        }
        _ => v,
    }
}

#[cold]
#[inline(never)]
fn write_lvalue_slot(vm: &mut Vm, slot_v: Value, new_val: Value) -> VmResult<()> {
    let Some(mut id) = slot_v.as_heap() else {
        return Ok(());
    };
    if vm.heap.blessed(id).is_none() {
        if let Some(HeapObj::Ref(tid)) = vm.heap.get(id) {
            if matches!(
                vm.heap.get(*tid),
                Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
            ) {
                id = *tid;
            }
        }
    }
    match vm.heap.get(id) {
        Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }) => {
            vm.write_lvalue_target(Value::from_heap(id), new_val)?;
        }
        _ => {}
    }
    Ok(())
}

#[inline(never)]
fn chomp_string_in_place(s: &mut String, irs: &str) -> i64 {
    if irs.is_empty() {
        let mut removed = 0i64;
        while s.ends_with('\n') {
            s.pop();
            removed += 1;
        }
        removed
    } else if s.ends_with(irs) {
        s.truncate(s.len() - irs.len());
        irs.chars().count() as i64
    } else {
        0
    }
}

#[inline(never)]
fn format_bytes_for_io(vm: &Vm, fh_val: Option<Value>, text: &str, text_is_utf8: bool) -> Vec<u8> {
    let io_id = fh_val
        .and_then(|f| resolve_io_id_ext(vm, f))
        .or(vm.selected_fh)
        .or_else(|| vm.get_std_io(SymId::STDOUT));
    let (binmode, utf8_layer, crlf_layer) = io_id
        .and_then(|id| match vm.heap.get(id) {
            Some(HeapObj::Io(io)) => Some((io.binmode, io.utf8_layer, io.crlf_layer)),
            _ => None,
        })
        .unwrap_or((false, false, false));
    let mut out = if utf8_layer {
        text.as_bytes().to_vec()
    } else if text.chars().all(|c| (c as u32) <= 0xFF) {
        let _ = (binmode, text_is_utf8);
        text.chars().map(|c| c as u8).collect()
    } else {
        text.as_bytes().to_vec()
    };
    if crlf_layer && out.contains(&b'\n') {
        let mut crlf_out = Vec::with_capacity(out.len() + 16);
        for &b in &out {
            if b == b'\n' {
                crlf_out.push(b'\r');
            }
            crlf_out.push(b);
        }
        out = crlf_out;
    }
    out
}

#[cold]
#[inline(never)]
fn is_combining_mark(c: char) -> bool {
    let cp = c as u32;
    (0x0300..=0x036F).contains(&cp)
        || (0x1AB0..=0x1AFF).contains(&cp)
        || (0x1DC0..=0x1DFF).contains(&cp)
        || (0x20D0..=0x20FF).contains(&cp)
        || (0xFE20..=0xFE2F).contains(&cp)
}

#[cold]
#[inline(never)]
fn ensure_taint_exec_name(vm: &mut Vm) {
    if !vm.exec_name_loaded {
        vm.exec_name_loaded = true;
        if let Ok(exe) = vm.sysops.current_exe() {
            let exe_s = vm.heap.alloc_str(exe.to_string_lossy().into_owned());
            let tx = vm.taint_value(exe_s);
            vm.heap.release(exe_s);
            vm.set_global_scalar(SymId::MAIN, SymId::EXEC_NAME, tx);
            if tx.is_heap() {
                vm.heap.release(tx);
            }
        }
        let env_id = vm.get_global_hash(SymId::MAIN, SymId::ENV);
        vm.orig_env_id = Some(env_id);
        vm.tainted_exec = true;
        return;
    }
    if !vm.tainted_exec {
        vm.tainted_exec = true;
        let env_id = vm.get_global_hash(SymId::MAIN, SymId::ENV);
        if vm.orig_env_id.is_none() {
            vm.orig_env_id = Some(env_id);
        }
        let xval = vm.get_global_scalar(SymId::MAIN, SymId::EXEC_NAME);
        if let Some(id) = xval.as_heap() {
            if !vm.is_value_tainted(xval) {
                vm.heap.set_tainted(id, true);
            }
        }
    }
}

#[cold]
#[inline(never)]
fn check_taint_args(vm: &mut Vm, args: &[Value], what: &str) -> VmResult<()> {
    for &a in args {
        vm.check_taint_value(a, what)?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn check_taint_env(vm: &mut Vm) -> VmResult<()> {
    vm.seed_taint_env_if_needed();
    vm.check_taint_env_alias()?;
    let env_id = vm.get_global_hash(SymId::MAIN, SymId::ENV);
    let mut insecure_env: Option<String> = None;
    if let Some(HeapObj::Hash(m)) = vm.heap.get(env_id) {
        if let Some(raw_pv) = m.get_str("PATH") {
            let pv = raw_pv.deref_cell(&vm.heap);
            if pv.is_defined(&vm.heap) {
                if vm.is_tainted(raw_pv) || vm.is_tainted(pv) {
                    insecure_env = Some("$ENV{PATH}".to_owned());
                } else {
                    let ps = pv.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    if !ps.is_empty() {
                        for seg in ps.split(':') {
                            if seg.is_empty() || !seg.starts_with('/') {
                                insecure_env = Some("$ENV{PATH}".to_owned());
                                break;
                            }
                            #[cfg(unix)]
                            {
                                if let Ok(md) = vm.sysops.metadata(Path::new(seg)) {
                                    let mode = md.permissions().mode();
                                    if (mode & 0o002) != 0 {
                                        insecure_env = Some("directory in $ENV{PATH}".to_owned());
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if insecure_env.is_none() {
            for var in ["IFS", "CDPATH", "ENV", "BASH_ENV"] {
                if let Some(raw_v) = m.get_str(var) {
                    let v = raw_v.deref_cell(&vm.heap);
                    if v.is_defined(&vm.heap) && (vm.is_tainted(raw_v) || vm.is_tainted(v)) {
                        insecure_env = Some(format!("$ENV{{{}}}", var));
                        break;
                    }
                }
            }
        }
        if insecure_env.is_none() {
            if let Some(raw_v) = m.get_str("TERM") {
                let v = raw_v.deref_cell(&vm.heap);
                if v.is_defined(&vm.heap) && (vm.is_tainted(raw_v) || vm.is_tainted(v)) {
                    let ts = v.to_perl_string(&vm.heap, &vm.interner);
                    if ts.bytes().any(|b| !matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'+' | b'.' | b'/')) {
                        insecure_env = Some("$ENV{TERM}".to_owned());
                    }
                }
            }
        }
    }
    if let Some(bad) = insecure_env {
        vm.check_taint_op(&bad)?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn taint_list_buf(vm: &mut Vm) {
    let len = vm.list_buf.len();
    for i in 0..len {
        let v = vm.list_buf[i];
        if v.is_defined(&vm.heap) && !vm.is_value_tainted(v) {
            let tv = vm.taint_value(v);
            if v.is_heap() {
                vm.heap.release(v);
            }
            vm.list_buf[i] = tv;
        }
    }
}

#[cold]
#[inline(never)]
fn record_orig_env_id_if_needed(vm: &mut Vm) {
    if vm.taint_mode == 0 {
        return;
    }
    if vm.orig_env_id.is_none() {
        let env_id = vm.get_global_hash(SymId::MAIN, SymId::ENV);
        vm.orig_env_id = Some(env_id);
    }
}

#[inline(never)]
fn taint_fresh_str(vm: &mut Vm, v: Value) -> Value {
    if vm.taint_mode != 0 {
        record_orig_env_id_if_needed(vm);
    }
    if vm.taint_mode != 0 && v.is_defined(&vm.heap) && !vm.is_value_tainted(v) {
        let tv = vm.taint_value(v);
        if v.is_heap() {
            vm.heap.release(v);
        }
        tv
    } else {
        v
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
pub fn call_builtin(
    vm: &mut Vm,
    id: BuiltinId,
    args: Vec<Value>,
    fh_val: Option<Value>,
    ctx: Context,
) -> VmResult<Value> {
    if vm.taint_mode != 0 {
        ensure_taint_exec_name(vm);
    }
    if vm.named_hashes_dirty || vm.caret_capture_dirty {
        vm.sync_underscore_lazy_capture()?;
    }
    match id {
        BuiltinId::Print | BuiltinId::Say => {
            let add_nl = id == BuiltinId::Say;
            if fh_val.is_none()
                && vm.selected_fh.is_none()
                && vm.tied_handles.is_empty()
                && vm.tied_scalars.is_empty()
                && !vm.named_hashes_dirty
                && !vm.caret_capture_dirty
                && !args.is_empty()
                && (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::UNINITIALIZED) == 0
                && !vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap)
                && vm.get_global_scalar_str(SymId::MAIN, SymId::OFS).is_empty()
                && vm.get_global_scalar_str(SymId::MAIN, SymId::ORS).is_empty()
                && vm.unicode_flags == 0
            {
                let mut out = String::new();
                let mut all_ascii = true;
                for &a in &args {
                    let s = a.to_perl_string(&vm.heap, &vm.interner);
                    if !s.is_ascii() {
                        all_ascii = false;
                        break;
                    }
                    out.push_str(&s);
                }
                if all_ascii {
                    if add_nl {
                        out.push('\n');
                    }
                    let ok = vm.write_to_handle_checked(None, out.as_bytes())?;
                    return Ok(if ok { Value::ONE } else { Value::UNDEF });
                }
            }
            builtin_print_slow(vm, add_nl, &args, fh_val)
        }
        BuiltinId::Bless => {
            if let (Some(&r), Some(&p)) = (args.first(), args.get(1)) {
                if let Some(target) = r.as_blessable_or_target(&vm.heap) {
                    if vm.bless_fast_eligible()
                        && !p.is_undef()
                        && p.as_blessable_or_target(&vm.heap).is_none()
                    {
                        let ps = p.to_perl_string(&vm.heap, &vm.interner).into_owned();
                        if !ps.is_empty() {
                            let sym = vm.intern_checked(&ps)?;
                            vm.heap.set_blessed(target, Some(sym));
                            vm.heap.retain(r);
                            return Ok(r);
                        }
                    }
                }
            }
            builtin_bless_slow(vm, &args)
        }
        BuiltinId::Shift => {
            let arr_id = if let Some(&a) = args.first() {
                vm.resolve_array_id(a)
            } else if vm.is_top_level_frame() {
                Some(vm.get_global_array(SymId::MAIN, SymId::ARGV))
            } else {
                Some(vm.current_args_array())
            };
            let Some(id) = arr_id else {
                return Ok(Value::UNDEF);
            };
            if vm.is_readonly(id) || vm.is_readonly_match_array(id) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            if !vm.tied_arrays.is_empty() {
                if let Some(tie_obj) = vm.tied_arrays.get_live(id, &vm.heap) {
                    if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::SHIFT_METHOD, &[], Context::Scalar) {
                        return res;
                    }
                    return Ok(Value::UNDEF);
                }
            }
            let shifted = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(id) {
                if arr.is_empty() {
                    None
                } else {
                    Some(arr.remove(0))
                }
            } else {
                None
            };
            if let Some(sv) = shifted {
                if !vm.elem_ref_cells.is_empty() {
                    vm.splice_array_elem_refs(id, 0, &[sv], 0);
                }
                if !vm.readonly_array_elems.is_empty() {
                    vm.shift_readonly_array_elems_left(id, 0, 1);
                }
            }
            let shifted = match shifted {
                Some(v) => Some(vm.deref_lvalue_consume(v)?),
                None => None,
            };
            Ok(shifted.unwrap_or(Value::UNDEF))
        }
        BuiltinId::Keys if ctx != Context::List && vm.tied_hashes.is_empty() && vm.each_iters.is_empty() => {
            if let Some(&h) = args.first() {
                if let Some(hid) = h.as_ref_target(&vm.heap).or_else(|| h.as_heap()) {
                    if vm.stash_hash_pkg(hid).is_none() {
                        if vm.is_named_capture_hash(hid) && vm.named_hashes_dirty {
                            let n = vm.named_capture_keys(vm.is_all_named_capture_hash(hid)).len() as i64;
                            return Ok(Value::from_i48_unchecked(n));
                        }
                        vm.refresh_errno_hash_if_needed(hid)?;
                        if let Some(HeapObj::Hash(m)) = vm.heap.get(hid) {
                            return Ok(Value::from_i48_unchecked(m.len() as i64));
                        }
                    }
                }
            }
            call_builtin_rest(vm, id, args, fh_val, ctx)
        }
        _ => call_builtin_rest(vm, id, args, fh_val, ctx),
    }
}

#[inline(never)]
fn builtin_print_slow(
    vm: &mut Vm,
    add_nl: bool,
    args: &[Value],
    fh_val: Option<Value>,
) -> VmResult<Value> {
    let tied_io_id = fh_val
        .and_then(|f| resolve_io_id_ext(vm, f))
        .or_else(|| if fh_val.is_none() { vm.selected_fh.or_else(|| vm.get_std_io(SymId::STDOUT)) } else { None });
    if let Some(io_id) = tied_io_id {
        if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
            return call_tied_print(vm, tie_obj, add_nl, args);
        }
    }
    if !vm.tied_scalars.is_empty() {
        let ofs_tied = vm
            .stashes
            .get(&(SymId::MAIN, SymId::OFS))
            .and_then(|&gid| match vm.heap.get(gid) {
                Some(HeapObj::Glob(g)) => g.scalar,
                _ => None,
            })
            .filter(|&cid| vm.tied_scalars.contains_live(cid, &vm.heap));
        let ors_tied = vm
            .stashes
            .get(&(SymId::MAIN, SymId::ORS))
            .and_then(|&gid| match vm.heap.get(gid) {
                Some(HeapObj::Glob(g)) => g.scalar,
                _ => None,
            })
            .filter(|&cid| vm.tied_scalars.contains_live(cid, &vm.heap));
        if ofs_tied.is_some() || ors_tied.is_some() {
            return builtin_print_tied_sep(vm, add_nl, args, fh_val, ofs_tied, ors_tied);
        }
    }
    let (ofs, _) = vm.read_global_scalar_str(SymId::MAIN, SymId::OFS)?;
    let (ors, _) = vm.read_global_scalar_str(SymId::MAIN, SymId::ORS)?;
    let mut out = String::new();
    let mut any_utf8 = false;
    let warn_uninit = (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::UNINITIALIZED) != 0
        || vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap);
    if args.is_empty() {
        let (u, u_owned) = read_underscore_maybe_tied(vm)?;
        if !u.is_defined(&vm.heap) && warn_uninit {
            let op_name = if add_nl { "say" } else { "print" };
            let msg = vm.err_at(&format!("Use of uninitialized value $_ in {}", op_name));
            let _ = vm.emit_runtime_warning(msg);
        }
        if crate::stdlib::is_utf8_flagged(vm, u) {
            any_utf8 = true;
        }
        out.push_str(&u.to_perl_string(&vm.heap, &vm.interner));
        if u_owned {
            vm.heap.release(u);
        }
    } else {
        let op_name = if add_nl { "say" } else { "print" };
        for (i, &a) in args.iter().enumerate() {
            if i > 0 && !ofs.is_empty() {
                out.push_str(&ofs);
            }
            if !a.is_defined(&vm.heap) && warn_uninit {
                let msg = if let Some(vname) = infer_uninit_print_arg_name(vm, i) {
                    vm.err_at(&format!("Use of uninitialized value {} in {}", vname, op_name))
                } else {
                    vm.err_at(&format!("Use of uninitialized value in {}", op_name))
                };
                let _ = vm.emit_runtime_warning(msg);
            }
            if crate::stdlib::is_utf8_flagged(vm, a) {
                any_utf8 = true;
            }
            out.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
        }
    }
    if add_nl {
        out.push('\n');
    } else if !ors.is_empty() {
        out.push_str(&ors);
    }
    warn_wide_char_in_print(vm, fh_val, &out);
    let bytes = format_bytes_for_io(vm, fh_val, &out, any_utf8);
    let fwd_fh = if let Some(f) = fh_val {
        let Some(io_id) = resolve_io_id_ext(vm, f) else {
            set_os_errno(vm, 9); // EBADF
            return Ok(Value::UNDEF);
        };
        if matches!(vm.heap.get(io_id), Some(HeapObj::Io(io)) if matches!(io.inner, IoInner::Closed)) {
            set_os_errno(vm, 9); // EBADF
            return Ok(Value::UNDEF);
        }
        Some(Value::from_heap(io_id))
    } else {
        None
    };
    let ok = vm.write_to_handle_checked(fwd_fh, &bytes)?;
    if ok {
        Ok(Value::ONE)
    } else {
        Ok(Value::UNDEF)
    }
}

#[cold]
#[inline(never)]
fn builtin_print_tied_sep(
    vm: &mut Vm,
    add_nl: bool,
    args: &[Value],
    fh_val: Option<Value>,
    ofs_tied: Option<GcId>,
    ors_tied: Option<GcId>,
) -> VmResult<Value> {
    let fwd_fh = if let Some(f) = fh_val {
        let Some(io_id) = resolve_io_id_ext(vm, f) else {
            set_os_errno(vm, 9);
            return Ok(vm.heap.alloc_str_val(""));
        };
        if matches!(vm.heap.get(io_id), Some(HeapObj::Io(io)) if matches!(io.inner, IoInner::Closed)) {
            set_os_errno(vm, 9);
            return Ok(vm.heap.alloc_str_val(""));
        }
        Some(Value::from_heap(io_id))
    } else {
        None
    };
    let mut all_ok = true;
    let write_piece = |vm: &mut Vm, piece: &str, is_utf8: bool| -> VmResult<bool> {
        if piece.is_empty() {
            return Ok(true);
        }
        warn_wide_char_in_print(vm, fh_val, piece);
        let bytes = format_bytes_for_io(vm, fh_val, piece, is_utf8);
        vm.write_to_handle_checked(fwd_fh, &bytes)
    };
    if args.is_empty() {
        let (u, u_owned) = read_underscore_maybe_tied(vm)?;
        let s = u.to_perl_string(&vm.heap, &vm.interner).into_owned();
        let u8f = crate::stdlib::is_utf8_flagged(vm, u);
        if u_owned {
            vm.heap.release(u);
        }
        all_ok &= write_piece(vm, &s, u8f)?;
    } else {
        let static_ofs = if ofs_tied.is_none() {
            vm.read_global_scalar_str(SymId::MAIN, SymId::OFS)?.0
        } else {
            String::new()
        };
        for (i, &a) in args.iter().enumerate() {
            if i > 0 {
                if let Some(cid) = ofs_tied {
                    let fv = vm.read_cell_maybe_tied(cid)?;
                    let fs = fv.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    let fu8 = crate::stdlib::is_utf8_flagged(vm, fv);
                    vm.heap.release(fv);
                    all_ok &= write_piece(vm, &fs, fu8)?;
                } else if !static_ofs.is_empty() {
                    all_ok &= write_piece(vm, &static_ofs, false)?;
                }
            }
            let s = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
            let u8f = crate::stdlib::is_utf8_flagged(vm, a);
            all_ok &= write_piece(vm, &s, u8f)?;
        }
    }
    if add_nl {
        all_ok &= write_piece(vm, "\n", false)?;
    } else if let Some(cid) = ors_tied {
        let fv = vm.read_cell_maybe_tied(cid)?;
        let fs = fv.to_perl_string(&vm.heap, &vm.interner).into_owned();
        let fu8 = crate::stdlib::is_utf8_flagged(vm, fv);
        vm.heap.release(fv);
        all_ok &= write_piece(vm, &fs, fu8)?;
    } else {
        let (static_ors, _) = vm.read_global_scalar_str(SymId::MAIN, SymId::ORS)?;
        if !static_ors.is_empty() {
            all_ok &= write_piece(vm, &static_ors, false)?;
        }
    }
    if all_ok {
        Ok(Value::ONE)
    } else {
        Ok(vm.heap.alloc_str_val(""))
    }
}

#[inline(never)]
fn builtin_bless_slow(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let Some(&r) = args.first() else {
        return Err("Not enough arguments for bless".to_owned());
    };
    let Some(target) = r.as_blessable_or_target(&vm.heap) else {
        return Err("Can't bless non-reference value".to_owned());
    };
    if vm.is_bless_immutable(target) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let pkg_sym = if let Some(&p) = args.get(1) {
        let wmask = vm.caller_warnings_mask(0);
        let ps = if p.is_undef() {
            if (wmask & crate::bytecode::warn_flags::UNINITIALIZED) != 0 {
                vm.emit_runtime_warning(vm.err_at("Use of uninitialized value in bless"))?;
            }
            String::new()
        } else if !vm.overloads.is_empty() && vm.is_overloaded(p) {
            vm.overload_to_perl_string(p)?
        } else if p.as_blessable_or_target(&vm.heap).is_some() {
            return Err(vm.err_at("Attempt to bless into a reference"));
        } else {
            p.to_perl_string(&vm.heap, &vm.interner).into_owned()
        };
        let sym = if ps.is_empty() {
            if (wmask & crate::bytecode::warn_flags::MISC) != 0 {
                vm.emit_runtime_warning(vm.err_at("Explicit blessing to '' (assuming package main)"))?;
            }
            SymId::MAIN
        } else {
            vm.intern_checked(&ps)?
        };
        vm.check_stash_ancestors_allowed(sym)?;
        vm.un_anonymize_stash(sym);
        let _ = vm.get_or_create_glob(sym, SymId::EMPTY);
        sym
    } else {
        let cp = vm.current_package();
        if vm.is_stash_anonymized(cp) {
            return Err(vm.err_at("Attempt to bless into a freed package"));
        }
        cp
    };
    vm.heap.set_blessed(target, Some(pkg_sym));
    vm.heap.retain(r);
    Ok(r)
}

#[cold]
#[inline(never)]
fn call_builtin_rest(
    vm: &mut Vm,
    id: BuiltinId,
    args: Vec<Value>,
    fh_val: Option<Value>,
    ctx: Context,
) -> VmResult<Value> {
    match id {
        BuiltinId::Print | BuiltinId::Say | BuiltinId::Bless | BuiltinId::Shift => unreachable!(),
        BuiltinId::Printf => {
            if args.is_empty() {
                return Ok(Value::ZERO);
            }
            if vm.taint_mode != 0 && vm.is_value_tainted(args[0]) {
                vm.check_taint_op("dependency in printf")?;
            }
            let tied_io_id = fh_val
                .and_then(|f| resolve_io_id_ext(vm, f))
                .or_else(|| if fh_val.is_none() { vm.selected_fh.or_else(|| vm.get_std_io(SymId::STDOUT)) } else { None });
            if let Some(io_id) = tied_io_id {
                if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
                    if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::PRINTF_METHOD, &args, Context::Scalar) {
                        return res;
                    }
                    let fmt = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
                    let (formatted, _) = perl_sprintf_op(vm, "printf", &fmt, &args[1..])?;
                    let sv = vm.heap.alloc_str(formatted);
                    let res = call_tied_method_opt(vm, tie_obj, SymId::PRINT_METHOD, &[sv], Context::Scalar);
                    vm.heap.release(sv);
                    return match res {
                        Some(r) => r,
                        None => Ok(Value::ONE),
                    };
                }
            }
            let fmt = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let (formatted, _) = perl_sprintf_op(vm, "printf", &fmt, &args[1..])?;
            let any_utf8 = args.iter().any(|&a| crate::stdlib::is_utf8_flagged(vm, a));
            let bytes = format_bytes_for_io(vm, fh_val, &formatted, any_utf8);
            let fwd_fh = if let Some(f) = fh_val {
                let Some(io_id) = resolve_io_id_ext(vm, f) else {
                    set_os_errno(vm, 9); // EBADF
                    return Ok(Value::UNDEF);
                };
                if matches!(vm.heap.get(io_id), Some(HeapObj::Io(io)) if matches!(io.inner, IoInner::Closed)) {
                    set_os_errno(vm, 9); // EBADF
                    return Ok(Value::UNDEF);
                }
                Some(Value::from_heap(io_id))
            } else {
                None
            };
            let ok = vm.write_to_handle_checked(fwd_fh, &bytes)?;
            if ok {
                Ok(Value::ONE)
            } else {
                Ok(Value::UNDEF)
            }
        }
        BuiltinId::Sprintf => {
            if args.is_empty() {
                return Ok(vm.heap.alloc_str(String::new()));
            }
            if args.len() == 2 && vm.taint_mode == 0 {
                if let Some(n) = args[1].as_inline_int() {
                    if n >= 0 {
                        let mut fbuf = [0u8; 8];
                        let fmt_bytes: Option<&[u8]> = if let Some((b, l)) = args[0].as_small_str() {
                            fbuf[..l].copy_from_slice(&b[..l]);
                            Some(&fbuf[..l])
                        } else if let Some(id) = args[0].as_heap() {
                            match vm.heap.get(id) {
                                Some(HeapObj::Str(s)) => Some(s.as_bytes()),
                                _ => None,
                            }
                        } else {
                            None
                        };
                        if let Some(fb) = fmt_bytes {
                            if let Some(v) = try_fast_sprintf_small_int(fb, n as u64) {
                                return Ok(v);
                            }
                        }
                    }
                }
            }
            if vm.taint_mode != 0 && vm.is_value_tainted(args[0]) {
                vm.check_taint_op("dependency in sprintf")?;
            }
            let fmt = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let (formatted, consumed_tainted) = perl_sprintf_op(vm, "sprintf", &fmt, &args[1..])?;
            let res = vm.heap.alloc_str(formatted);
            if consumed_tainted {
                Ok(taint_fresh_str(vm, res))
            } else {
                Ok(res)
            }
        }
        BuiltinId::Open => builtin_open(vm, &args),
        BuiltinId::Close => {
            let io_id = if let Some(&fh) = args.first() {
                let Some(id) = resolve_io_id_ext(vm, fh) else {
                    set_os_errno(vm, 9);
                    let warn_on = vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap)
                        || (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::IO) != 0;
                    if warn_on {
                        let fh_eff = read_lvalue_slot(vm, fh).deref_cell(&vm.heap);
                        let disp = if let Some(gid) = extract_glob_gc_id(vm, fh_eff) {
                            if let Some(HeapObj::Glob(g)) = vm.heap.get(gid) {
                                if g.name != SymId::EMPTY {
                                    vm.interner.resolve(g.name).to_owned()
                                } else {
                                    infer_fh_conflict_name(vm, fh_eff)
                                }
                            } else {
                                infer_fh_conflict_name(vm, fh_eff)
                            }
                        } else {
                            infer_fh_conflict_name(vm, fh_eff)
                        };
                        if !disp.is_empty() {
                            let w = vm.err_at_cur_parts("close() on unopened filehandle ", &disp, "");
                            let saved_list = std::mem::take(&mut vm.list_buf);
                            let saved_lw = vm.list_written;
                            let _ = vm.emit_runtime_warning(w);
                            vm.list_buf = saved_list;
                            vm.list_written = saved_lw;
                        }
                    }
                    return Ok(Value::FALSE);
                };
                id
            } else {
                let Some(id) = vm.selected_fh.or_else(|| vm.get_std_io(SymId::STDOUT)) else {
                    set_os_errno(vm, 9);
                    return Ok(Value::FALSE);
                };
                id
            };
            if vm
                .ext_state_mut::<HashMap<u32, PendingSocket>>(EXT_PENDING_SOCKETS)
                .remove(&io_id.0)
                .is_some()
            {
                return Ok(Value::ONE);
            }
            if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
                if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::CLOSE_METHOD, &[], Context::Scalar) {
                    return res;
                }
                return Ok(Value::ONE);
            }
            if matches!(vm.heap.get(io_id), Some(HeapObj::Io(io)) if matches!(io.inner, IoInner::Closed)) {
                set_os_errno(vm, 9);
                return Ok(Value::FALSE);
            }
            let forked_pid = vm.forked_pipe_pids.remove(&io_id.0);
            // Extract child process (if PipeRead/PipeWrite) before close_io so we can capture $?
            let mut pipe_child = None;
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            let mut is_stdin = false;
            if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                match &mut io.inner {
                    #[cfg(all(unix, not(target_arch = "wasm32")))]
                    IoInner::Stdin => {
                        is_stdin = true;
                    }
                    IoInner::PipeRead(_, ref mut c) => {
                        pipe_child = c.take();
                    }
                    IoInner::PipeWrite(_, ref mut c) => {
                        pipe_child = c.take();
                    }
                    _ => {}
                }
            }
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            if is_stdin && vm.capture_stdout.is_none() {
                let _ = vm.sysops.close_fd(0);
            }
            let old_io_bytes = match vm.heap.get(io_id) {
                Some(HeapObj::Io(io)) => io.in_memory_bytes(),
                _ => 0,
            };
            let sync = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                io.close_io()
            } else {
                None
            };
            if old_io_bytes != 0 {
                vm.heap.record_container_delta(old_io_bytes, 0);
            }
            if let Some((cell_id, buf, dirty)) = sync {
                if !dirty {
                    drop(buf);
                    vm.heap.release_id(cell_id);
                } else {
                    if vm.is_lvalue_slot_readonly(Value::from_heap(cell_id)) {
                        drop(buf);
                        vm.heap.release_id(cell_id);
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    let data = if buf.is_ascii() {
                        if let Err(e) = vm
                            .check_str_budget(buf.len())
                            .and_then(|()| vm.check_heap_budget_add(buf.capacity()))
                        {
                            drop(buf);
                            vm.heap.release_id(cell_id);
                            return Err(e);
                        }
                        // SAFETY: All bytes are valid 7-bit ASCII (hence valid UTF-8); moves `buf` with zero copy.
                        unsafe { String::from_utf8_unchecked(buf) }
                    } else {
                        let est_len = buf
                            .len()
                            .saturating_add(buf.iter().filter(|&&b| b >= 0x80).count());
                        if let Err(e) = vm
                            .check_str_budget(est_len)
                            .and_then(|()| vm.check_heap_budget_add(buf.capacity().saturating_add(est_len)))
                        {
                            drop(buf);
                            vm.heap.release_id(cell_id);
                            return Err(e);
                        }
                        raw_bytes_to_perl_str(&buf)
                    };
                    let sv = vm.heap.alloc_str(data);
                    let wres = vm.write_lvalue_target(Value::from_heap(cell_id), sv);
                    vm.heap.release(sv);
                    vm.heap.release_id(cell_id);
                    wres?;
                }
            }
            let mut close_ok = true;
            #[allow(unused_mut)]
            if let Some(mut child) = pipe_child {
                #[cfg(all(unix, not(target_arch = "wasm32")))]
                {
                    let cpid = child.id() as i32;
                    let mut child_guard = std::mem::ManuallyDrop::new(child);
                    loop {
                        match vm.sysops.waitpid(cpid, 0) {
                            Ok((_, raw)) => {
                                vm.set_global_scalar(SymId::MAIN, SymId::CHILD_ERR, Value::from_i48_unchecked(raw as i64));
                                if raw != 0 {
                                    set_os_errno(vm, 0);
                                    close_ok = false;
                                }
                                break;
                            }
                            Err(e) if e.errno() == 4 => {
                                // EINTR: dispatch pending signal handlers (e.g. SIGALRM) and retry waitpid!
                                if vm.has_sig_handlers && vm.sysops.has_pending_signals() {
                                    if let Err(e) = vm.dispatch_pending_signals() {
                                        let _ = &mut child_guard;
                                        return Err(e);
                                    }
                                }
                            }
                            Err(e) => {
                                set_os_errno(vm, e.errno());
                                close_ok = false;
                                break;
                            }
                        }
                    }
                }
                #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
                match child.wait() {
                    Ok(status) => {
                        let raw = status.code().unwrap_or(0) << 8;
                        vm.set_global_scalar(SymId::MAIN, SymId::CHILD_ERR, Value::from_i48_unchecked(raw as i64));
                        if raw != 0 {
                            set_os_errno(vm, 0);
                            close_ok = false;
                        }
                    }
                    Err(e) => {
                        set_os_errno(vm, e.raw_os_error().unwrap_or(10));
                        close_ok = false;
                    }
                }
            }
            if let Some(cpid) = forked_pid {
                loop {
                    match vm.sysops.waitpid(cpid, 0) {
                        Ok((_, status)) => {
                            vm.set_global_scalar(SymId::MAIN, SymId::CHILD_ERR, Value::from_i48_unchecked(status as i64));
                            if status != 0 {
                                close_ok = false;
                            }
                            break;
                        }
                        Err(e) if e.errno() == 4 => {
                            if vm.has_sig_handlers && vm.sysops.has_pending_signals() {
                                vm.dispatch_pending_signals()?;
                            }
                        }
                        Err(e) => {
                            set_os_errno(vm, e.errno());
                            close_ok = false;
                            break;
                        }
                    }
                }
            }
            Ok(if close_ok { Value::ONE } else { Value::FALSE })
        }
        BuiltinId::Read => {
            if args.len() < 3 {
                return Ok(Value::UNDEF);
            }
            if let Some(io_id) = resolve_io_id_ext(vm, args[0]) {
                if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
                    let read_sym = vm.interner.intern("READ");
                    return match call_tied_method_opt(vm, tie_obj, read_sym, &args[1..], Context::Scalar) {
                        Some(res) => res,
                        None => Ok(Value::UNDEF),
                    };
                }
            }
            let raw_len = args[2].to_i64(&vm.heap);
            if raw_len < 0 {
                return Err(vm.err_at("Negative length"));
            }
            let len = raw_len as usize;
            vm.check_str_budget(len)?;
            let pre_offset: Option<(String, bool, usize)> = if args.len() >= 4 {
                let off = args[3].to_i64(&vm.heap);
                let cur_val = read_scalar_arg(vm, args[1]);
                let cur_is_utf8 = crate::stdlib::is_utf8_flagged(vm, cur_val);
                let cur = cur_val.to_perl_string(&vm.heap, &vm.interner).into_owned();
                let cur_char_len = cur.chars().count();
                let start = if off < 0 {
                    let s = cur_char_len as i64 + off;
                    if s < 0 {
                        return Err(vm.err_at("Offset outside string"));
                    }
                    s as usize
                } else {
                    off as usize
                };
                vm.check_str_budget(start.saturating_add(len))?;
                Some((cur, cur_is_utf8, start))
            } else {
                None
            };
            let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
                set_os_errno(vm, 9);
                return Ok(Value::UNDEF);
            };
            let (is_utf8, inmem_cost) = if let Some(HeapObj::Io(io)) = vm.heap.get(io_id) {
                (io.utf8_layer, io.in_memory_peek_read_cost(Some(len), true, None))
            } else {
                return Ok(Value::UNDEF);
            };
            if len > 0 {
                if let Some((raw_len, dec_len)) = inmem_cost {
                    vm.check_str_budget(dec_len)?;
                    let alloc_need = if dec_len == raw_len {
                        raw_len
                    } else {
                        raw_len.saturating_add(dec_len)
                    };
                    vm.check_heap_budget_add(alloc_need)?;
                } else {
                    vm.check_heap_budget_add(len)?;
                }
            }
            let (text, n, valid_utf8) = if len == 0 {
                (String::new(), 0, true)
            } else if is_utf8 {
                let res = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                    io.read_n_utf8_chars(len)
                } else {
                    return Ok(Value::UNDEF);
                };
                match res {
                    Ok(Some((s, all_valid))) => {
                        vm.check_str_budget(s.len())?;
                        vm.check_heap_budget_add(s.capacity())?;
                        let chars = s.chars().count();
                        (s, chars, all_valid)
                    }
                    Ok(None) => (String::new(), 0, true),
                    Err(e) => {
                        let errno = e.raw_os_error().unwrap_or_else(crate::platform::os_last_errno);
                        set_os_errno(vm, errno);
                        return Ok(Value::UNDEF);
                    }
                }
            } else {
                let res = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                    io.read_some(len)
                } else {
                    return Ok(Value::UNDEF);
                };
                let bytes = match res {
                    Ok(b) => b,
                    Err(e) => {
                        let errno = e.raw_os_error().unwrap_or_else(crate::platform::os_last_errno);
                        set_os_errno(vm, errno);
                        return Ok(Value::UNDEF);
                    }
                };
                let n = bytes.len();
                let t = if bytes.is_ascii() {
                    vm.check_str_budget(bytes.len())?;
                    vm.check_heap_budget_add(bytes.capacity())?;
                    // SAFETY: all bytes are ASCII (valid UTF-8)
                    unsafe { String::from_utf8_unchecked(bytes) }
                } else {
                    let dec_len = bytes
                        .len()
                        .saturating_add(bytes.iter().filter(|&&b| b >= 0x80).count());
                    vm.check_str_budget(dec_len)?;
                    vm.check_heap_budget_add(bytes.capacity().saturating_add(dec_len))?;
                    raw_bytes_to_perl_str(&bytes)
                };
                (t, n, true)
            };
            let mark_utf8 = is_utf8 && !text.is_ascii() && valid_utf8;
            let s = if let Some((cur, cur_is_utf8, start_char)) = pre_offset {
                let cur_char_len = cur.chars().count();
                let need = cur.len().saturating_add(text.len()).saturating_add(start_char.saturating_sub(cur_char_len));
                vm.check_str_budget(need)?;
                let mut out = String::new();
                out.try_reserve(need)
                    .map_err(|_| "Out of memory during read\n".to_owned())?;
                if start_char >= cur_char_len {
                    out.push_str(&cur);
                    for _ in cur_char_len..start_char {
                        out.push('\0');
                    }
                } else {
                    let byte_end = cur
                        .char_indices()
                        .nth(start_char)
                        .map(|(bi, _)| bi)
                        .unwrap_or(cur.len());
                    out.push_str(&cur[..byte_end]);
                }
                out.push_str(&text);
                let res_utf8 =
                    cur_is_utf8 || mark_utf8 || out.chars().any(|c| (c as u32) > 0xFF);
                if res_utf8 {
                    let sid = vm.heap.alloc(HeapObj::Str(out));
                    let val = Value::from_heap(sid);
                    crate::stdlib::mark_utf8_str_val(vm, val);
                    val
                } else {
                    vm.heap.alloc_str(out)
                }
            } else if mark_utf8 {
                let sid = vm.heap.alloc(HeapObj::Str(text));
                let val = Value::from_heap(sid);
                crate::stdlib::mark_utf8_str_val(vm, val);
                val
            } else {
                vm.heap.alloc_str(text)
            };
            let s = taint_fresh_str(vm, s);
            let store_res = store_lvalue_arg_maybe_tied(vm, args[1], s);
            vm.heap.release(s);
            store_res?;
            Ok(Value::from_i64(n as i64, &mut vm.heap))
        }
        BuiltinId::Seek => {
            if args.len() < 3 {
                return Ok(Value::ZERO);
            }
            let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
                return Ok(Value::ZERO);
            };
            if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
                let seek_sym = vm.interner.intern("SEEK");
                return match call_tied_method_opt(vm, tie_obj, seek_sym, &args[1..3], Context::Scalar) {
                    Some(res) => res,
                    None => Ok(Value::ZERO),
                };
            }
            let pos = args[1].to_i64(&vm.heap);
            let whence = args[2].to_i64(&vm.heap);
            let ok = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                io.seek(pos, whence as i32).is_ok()
            } else {
                false
            };
            Ok(Value::from_bool(ok))
        }
        BuiltinId::Tell => {
            let io_id_opt = if let Some(fh) = args.first().copied() {
                let resolved = resolve_io_id_ext(vm, fh);
                if let Some(id) = resolved {
                    if let Some(&tie_obj) = vm.tied_handles.get(&id) {
                        let tell_sym = vm.interner.intern("TELL");
                        return match call_tied_method_opt(vm, tie_obj, tell_sym, &[], Context::Scalar) {
                            Some(res) => res,
                            None => Ok(Value::from_i48_unchecked(-1)),
                        };
                    }
                    if let Some(HeapObj::Io(io)) = vm.heap.get(id) {
                        if !matches!(io.inner, IoInner::Closed) {
                            let ln = io.lineno;
                            vm.last_read_io = Some(id);
                            if let Some((b, l)) = fh.as_small_str() {
                                let name = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                                let sym = vm.interner.intern(name);
                                let pkg = vm.current_package();
                                if let Some(&gid) = vm.stashes.get(&(pkg, sym)).or_else(|| vm.stashes.get(&(SymId::MAIN, sym))) {
                                    vm.last_read_fh_weak = Some((gid, vm.heap.slot_gen(gid)));
                                }
                            } else if let Some(fid) = fh.as_heap() {
                                match vm.heap.get(fid) {
                                    Some(HeapObj::ScalarCell(_) | HeapObj::Glob(_)) => {
                                        vm.last_read_fh_weak = Some((fid, vm.heap.slot_gen(fid)));
                                    }
                                    Some(HeapObj::Ref(tid)) if matches!(vm.heap.get(*tid), Some(HeapObj::Glob(_))) => {
                                        let tid = *tid;
                                        vm.last_read_fh_weak = Some((tid, vm.heap.slot_gen(tid)));
                                    }
                                    Some(HeapObj::Str(s)) => {
                                        let name = s.clone();
                                        let sym = vm.interner.intern(&name);
                                        let pkg = vm.current_package();
                                        if let Some(&gid) = vm.stashes.get(&(pkg, sym)).or_else(|| vm.stashes.get(&(SymId::MAIN, sym))) {
                                            vm.last_read_fh_weak = Some((gid, vm.heap.slot_gen(gid)));
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            let lno = Value::from_i64(ln as i64, &mut vm.heap);
                            vm.set_global_scalar(SymId::MAIN, SymId::INPUT_LINE_NO, lno);
                            vm.heap.release(lno);
                        }
                    }
                } else {
                    vivify_unopened_tell_fh(vm, fh)?;
                }
                resolved
            } else {
                vm.last_read_io
            };
            let Some(io_id) = io_id_opt else {
                return Ok(Value::from_i48_unchecked(-1));
            };
            if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
                let tell_sym = vm.interner.intern("TELL");
                return match call_tied_method_opt(vm, tie_obj, tell_sym, &[], Context::Scalar) {
                    Some(res) => res,
                    None => Ok(Value::from_i48_unchecked(-1)),
                };
            }
            let pos = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                io.tell_pos().map(|p| p as i64).unwrap_or(-1)
            } else {
                -1
            };
            Ok(Value::from_i64(pos, &mut vm.heap))
        }
        BuiltinId::Eof => {
            if let Some(fh) = args.first().copied() {
                if Some(fh) == Value::from_small_str("\x00ARGV") {
                    if let Some(argv_io) = vm.get_std_io(SymId::ARGV) {
                        if let Some(&tie_obj) = vm.tied_handles.get(&argv_io) {
                            vm.last_read_io = Some(argv_io);
                            let eof_sym = vm.interner.intern("EOF");
                            if let Some(res) = call_tied_method_opt(
                                vm,
                                tie_obj,
                                eof_sym,
                                &[Value::from_i48_unchecked(2)],
                                Context::Scalar,
                            ) {
                                return res;
                            }
                        }
                    }
                    return Ok(Value::from_bool(vm.check_argv_eof()?));
                }
                let Some(io_id) = resolve_io_id_ext(vm, fh) else {
                    return Ok(Value::ONE);
                };
                if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
                    vm.last_read_io = Some(io_id);
                    let eof_sym = vm.interner.intern("EOF");
                    if let Some(res) = call_tied_method_opt(
                        vm,
                        tie_obj,
                        eof_sym,
                        &[Value::ONE],
                        Context::Scalar,
                    ) {
                        return res;
                    }
                }
                let eof = match vm.heap.get_mut(io_id) {
                    Some(HeapObj::Io(io)) => io.is_at_eof(),
                    _ => true,
                };
                return Ok(Value::from_bool(eof));
            }
            let Some(io_id) = vm.last_read_io else {
                return Ok(Value::ONE);
            };
            if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
                let eof_sym = vm.interner.intern("EOF");
                if let Some(res) = call_tied_method_opt(
                    vm,
                    tie_obj,
                    eof_sym,
                    &[Value::ZERO],
                    Context::Scalar,
                ) {
                    return res;
                }
            }
            let eof = match vm.heap.get_mut(io_id) {
                Some(HeapObj::Io(io)) => io.is_at_eof(),
                _ => true,
            };
            Ok(Value::from_bool(eof))
        }
        BuiltinId::Binmode => {
            let Some(&fh) = args.first() else {
                return Ok(Value::UNDEF);
            };
            let Some(io_id) = resolve_io_id_ext(vm, fh) else {
                set_os_errno(vm, 9);
                return Ok(Value::UNDEF);
            };
            if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
                let bm_sym = vm.interner.intern("BINMODE");
                let extra = if args.len() >= 2 { &args[1..2] } else { &[] };
                if let Some(res) = call_tied_method_opt(vm, tie_obj, bm_sym, extra, Context::Scalar) {
                    return res;
                }
                return Ok(Value::ONE);
            }
            let layer = args
                .get(1)
                .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
                .unwrap_or_default();
            if let Some((eno, msg)) = ensure_perlio_layer_loaded(vm, &layer)? {
                set_os_errno(vm, eno);
                let wmsg = format!("{} at {} line {}.\n", msg, vm.current_file(), vm.current_line());
                let _ = vm.emit_runtime_warning(wmsg);
                return Ok(Value::UNDEF);
            }
            let res = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                Some(io.binmode_layer(&layer))
            } else {
                None
            };
            match res {
                Some(Ok(())) => Ok(Value::ONE),
                Some(Err((eno, msg))) => {
                    set_os_errno(vm, eno);
                    let wmsg = format!("{} at {} line {}.\n", msg, vm.current_file(), vm.current_line());
                    let _ = vm.emit_runtime_warning(wmsg);
                    Ok(Value::UNDEF)
                }
                None => Ok(Value::UNDEF),
            }
        }
        BuiltinId::Select => {
            if args.len() == 2 || args.len() == 3 {
                return Err(vm.err_at("Not enough arguments for select system call"));
            }
            if args.len() >= 5 {
                return Err(vm.err_at("Too many arguments for select system call"));
            }
            if args.len() == 4 {
                return builtin_select4(vm, &args, ctx);
            }
            let mut autoviv_owned: Option<Value> = None;
            let arg0 = if let Some(&a0) = args.first() {
                if let Some(rv) = autovivify_fh_cell_if_undef(vm, a0)? {
                    autoviv_owned = Some(rv);
                    Some(rv)
                } else {
                    Some(read_lvalue_slot(vm, a0).deref_cell(&vm.heap))
                }
            } else {
                None
            };
            let prev_fh_key = if !args.is_empty() {
                Some(save_selected_fh_format_state(vm))
            } else {
                None
            };
            let out = match vm.exec_select1(arg0) {
                Ok(v) => v,
                Err(e) => {
                    if let Some(rv) = autoviv_owned {
                        vm.heap.release(rv);
                    }
                    return Err(e);
                }
            };
            if let Some(rv) = autoviv_owned {
                vm.heap.release(rv);
            }
            if let Some(old_key) = prev_fh_key {
                vivify_selected_glob_io(vm);
                load_selected_fh_format_state(vm, old_key);
            }
            Ok(out)
        }
        BuiltinId::Select4 => builtin_select4(vm, &args, ctx),
        BuiltinId::Getc => {
            let fh = args.first().copied();
            let io_id = if let Some(f) = fh {
                resolve_io_id_ext(vm, f)
            } else {
                vm.get_std_io(SymId::STDIN)
            };
            let Some(id) = io_id else {
                return Ok(Value::UNDEF);
            };
            if let Some(&tie_obj) = vm.tied_handles.get(&id) {
                if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::GETC_METHOD, &[], Context::Scalar) {
                    return res;
                }
                return Ok(Value::UNDEF);
            }
            let (b0, is_utf8) = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(id) {
                (io.read_some(1).unwrap_or_default(), io.utf8_layer)
            } else {
                (Vec::new(), false)
            };
            if b0.is_empty() {
                Ok(Value::UNDEF)
            } else if is_utf8 && b0[0] >= 0x80 {
                let extra = if (b0[0] & 0xE0) == 0xC0 {
                    1
                } else if (b0[0] & 0xF0) == 0xE0 {
                    2
                } else if (b0[0] & 0xF8) == 0xF0 {
                    3
                } else {
                    0
                };
                let mut buf = b0;
                if extra > 0 {
                    if let Some(HeapObj::Io(io)) = vm.heap.get_mut(id) {
                        buf.extend_from_slice(&io.read_some(extra).unwrap_or_default());
                    }
                }
                let s = String::from_utf8_lossy(&buf).into_owned();
                let sid = vm.heap.alloc(HeapObj::Str(s));
                let val = Value::from_heap(sid);
                crate::stdlib::mark_utf8_str_val(vm, val);
                Ok(taint_fresh_str(vm, val))
            } else {
                let val = vm.heap.alloc_str((b0[0] as char).to_string());
                Ok(taint_fresh_str(vm, val))
            }
        }
        BuiltinId::Chomp => {
            let irs_val = vm.read_global_scalar_owned(SymId::MAIN, SymId::IRS)?;
            if !irs_val.is_defined(&vm.heap) {
                vm.heap.release(irs_val);
                return Ok(Value::ZERO);
            }
            let irs_tainted = vm.taint_mode != 0 && vm.is_tainted(irs_val);
            let irs = irs_val.to_perl_string(&vm.heap, &vm.interner).into_owned();
            vm.heap.release(irs_val);
            let mut any_tainted = irs_tainted;
            let total = builtin_chomp_impl(vm, &args, &irs, &mut any_tainted)?;
            let rv = Value::from_i48_unchecked(total);
            Ok(if any_tainted { taint_fresh_str(vm, rv) } else { rv })
        }
        BuiltinId::Chop => {
            let last_ch = builtin_chop_impl(vm, &args)?;
            Ok(last_ch)
        }
        BuiltinId::Length => {
            if is_cur_bytes_mode(vm) {
                return crate::stdlib::bytes_length(vm, args, ctx);
            }
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let res = (|| -> VmResult<Value> {
                if !v.is_defined(&vm.heap) {
                    return Ok(Value::UNDEF);
                }
                if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                    if let Some(res) = vm.call_unary_overload(v, "\"\"") {
                        let rv = res?;
                        if !rv.is_defined(&vm.heap) {
                            let warn_uninit = (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::UNINITIALIZED) != 0
                                || vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap);
                            if warn_uninit {
                                let msg = vm.err_at("Use of uninitialized value in length");
                                let _ = vm.emit_runtime_warning(msg);
                            }
                            return Ok(Value::ZERO);
                        }
                        let s = rv.to_perl_string(&vm.heap, &vm.interner);
                        let len = if s.is_ascii() { s.len() as i64 } else { perl_str_char_len(&s) as i64 };
                        vm.heap.release(rv);
                        return Ok(Value::from_i48_unchecked(len));
                    }
                    let s = vm.overload_to_perl_string(v)?;
                    let len = if s.is_ascii() { s.len() as i64 } else { perl_str_char_len(&s) as i64 };
                    return Ok(Value::from_i48_unchecked(len));
                }
                if let Some(sid) = v.as_heap() {
                    if let Some(is_asc) = vm.heap.str_is_ascii(sid) {
                        if let Some(HeapObj::Str(s)) = vm.heap.get(sid) {
                            let len = if is_asc {
                                s.len() as i64
                            } else {
                                perl_str_char_len(s) as i64
                            };
                            return Ok(Value::from_i48_unchecked(len));
                        }
                    }
                }
                let s = v.to_perl_string(&vm.heap, &vm.interner);
                let len = if s.is_ascii() {
                    s.len() as i64
                } else {
                    perl_str_char_len(&s) as i64
                };
                Ok(Value::from_i48_unchecked(len))
            })();
            if owned {
                vm.heap.release(v);
            }
            res
        }
        BuiltinId::Substr => {
            if is_cur_bytes_mode(vm) {
                return crate::stdlib::bytes_substr(vm, args, ctx);
            }
            if args.len() < 2 {
                return Ok(Value::UNDEF);
            }
            let offset_arg = if !vm.overloads.is_empty() && vm.is_overloaded(args[1]) {
                let f = vm.overload_to_f64(args[1])?;
                if f.is_finite() { f.trunc() as i64 } else { 0 }
            } else {
                args[1].to_i64(&vm.heap)
            };
            let len_arg = if args.len() >= 3 {
                if args[2].is_defined(&vm.heap) {
                    let l = if !vm.overloads.is_empty() && vm.is_overloaded(args[2]) {
                        let f = vm.overload_to_f64(args[2])?;
                        if f.is_finite() { f.trunc() as i64 } else { 0 }
                    } else {
                        args[2].to_i64(&vm.heap)
                    };
                    Some(l)
                } else {
                    if (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::UNINITIALIZED) != 0
                        || vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap)
                    {
                        let msg = vm.err_at("Use of uninitialized value in substr");
                        let _ = vm.emit_runtime_warning(msg);
                    }
                    Some(0)
                }
            } else {
                None
            };
            if args.len() < 4 {
                let ov_str = if !vm.overloads.is_empty() && vm.is_overloaded(args[0]) {
                    Some(vm.overload_to_perl_string(args[0])?)
                } else {
                    None
                };
                if ov_str.is_none() && offset_arg >= 0 && len_arg.map_or(true, |l| l >= 0) {
                    let str_sid = args[0].as_heap().and_then(|id| match vm.heap.get(id) {
                        Some(HeapObj::Str(_)) => Some(id),
                        Some(HeapObj::ScalarCell(inner)) => inner
                            .as_heap()
                            .filter(|&sid| matches!(vm.heap.get(sid), Some(HeapObj::Str(_)))),
                        _ => None,
                    });
                    if let Some(sid) = str_sid {
                        if let Some((bs, be)) = vm.heap.utf8_substr_range(
                            sid,
                            offset_arg as usize,
                            len_arg.map(|l| l as usize),
                        ) {
                            let owned_or_small = match vm.heap.get(sid) {
                                Some(HeapObj::Str(s)) => {
                                    let slice = &s[bs..be];
                                    if vm.taint_mode == 0 {
                                        if let Some(ss) = Value::from_small_str(slice) {
                                            return Ok(ss);
                                        }
                                    }
                                    Some(slice.to_owned())
                                }
                                _ => None,
                            };
                            if let Some(owned) = owned_or_small {
                                let res = vm.heap.alloc_str(owned);
                                return Ok(maybe_taint_result(vm, res, &args));
                            }
                        }
                    }
                }
                let arg0_ascii = if ov_str.is_some() {
                    None
                } else {
                    args[0]
                        .as_heap()
                        .and_then(|sid| vm.heap.str_is_ascii(sid))
                };
                let owned_slice = {
                    let s_cow = if let Some(ref ov) = ov_str {
                        std::borrow::Cow::Borrowed(ov.as_str())
                    } else {
                        args[0].to_perl_string(&vm.heap, &vm.interner)
                    };
                    let s = s_cow.as_ref();
                    if arg0_ascii.unwrap_or_else(|| s.is_ascii()) {
                        let total = s.len() as i64;
                        let start_raw = if offset_arg < 0 { total + offset_arg } else { offset_arg };
                        let end_raw = match len_arg {
                            Some(len) if len < 0 => total + len,
                            Some(len) => start_raw + len,
                            None => total,
                        };
                        if offset_arg > total || (start_raw < 0 && end_raw < 0) {
                            if vm.caller_warnings_mask(0) != 0
                                || vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap)
                            {
                                let msg = vm.err_at("substr outside of string");
                                let _ = vm.emit_runtime_warning(msg);
                            }
                            return Ok(Value::UNDEF);
                        }
                        let start = start_raw.clamp(0, total) as usize;
                        let end = end_raw.clamp(start as i64, total) as usize;
                        let slice = &s[start..end];
                        if vm.taint_mode == 0 {
                            if let Some(ss) = Value::from_small_str(slice) {
                                return Ok(ss);
                            }
                        }
                        slice.to_owned()
                    } else {
                        let has_ext = s.contains(EXT_UTF8_PREFIX);
                        let total = if has_ext {
                            perl_str_char_len(s) as i64
                        } else {
                            s.chars().count() as i64
                        };
                        let start_raw = if offset_arg < 0 { total + offset_arg } else { offset_arg };
                        let end_raw = match len_arg {
                            Some(len) if len < 0 => total + len,
                            Some(len) => start_raw + len,
                            None => total,
                        };
                        if offset_arg > total || (start_raw < 0 && end_raw < 0) {
                            if vm.caller_warnings_mask(0) != 0
                                || vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap)
                            {
                                let msg = vm.err_at("substr outside of string");
                                let _ = vm.emit_runtime_warning(msg);
                            }
                            return Ok(Value::UNDEF);
                        }
                        let start_c = start_raw.clamp(0, total) as usize;
                        let end_c = end_raw.clamp(start_c as i64, total) as usize;
                        let byte_start = if has_ext {
                            perl_char_byte_offset(s, start_c)
                        } else {
                            s.char_indices().nth(start_c).map(|(b, _)| b).unwrap_or(s.len())
                        };
                        let byte_end = if end_c == start_c {
                            byte_start
                        } else if has_ext {
                            byte_start + perl_char_byte_offset(&s[byte_start..], end_c - start_c)
                        } else {
                            s[byte_start..]
                                .char_indices()
                                .nth(end_c - start_c)
                                .map(|(b, _)| byte_start + b)
                                .unwrap_or(s.len())
                        };
                        let slice = &s[byte_start..byte_end];
                        if vm.taint_mode == 0 {
                            if let Some(ss) = Value::from_small_str(slice) {
                                return Ok(ss);
                            }
                        }
                        slice.to_owned()
                    }
                };
                let res = vm.heap.alloc_str(owned_slice);
                return Ok(maybe_taint_result(vm, res, &args));
            }

            let mut repl_stack = [0u8; 64];
            let mut repl_owned: Option<String> = None;
            let repl_len: usize;
            let repl_is_ascii: bool;
            let repl_is_utf8 = crate::stdlib::is_utf8_flagged(vm, args[3]);
            {
                let rcow = if !vm.overloads.is_empty() && vm.is_overloaded(args[3]) {
                    std::borrow::Cow::Owned(vm.overload_to_perl_string(args[3])?)
                } else {
                    args[3].to_perl_string(&vm.heap, &vm.interner)
                };
                repl_is_ascii = rcow.is_ascii();
                repl_len = rcow.len();
                if repl_len <= 64 {
                    repl_stack[..repl_len].copy_from_slice(rcow.as_bytes());
                } else {
                    repl_owned = Some(rcow.into_owned());
                }
            }
            let repl_str: &str = if let Some(ref ro) = repl_owned {
                ro.as_str()
            } else {
                unsafe { std::str::from_utf8_unchecked(&repl_stack[..repl_len]) }
            };
            let arg0_is_tied = args[0].as_heap().is_some_and(|id| match vm.heap.get(id) {
                Some(HeapObj::ScalarCell(_)) => vm.get_tied_scalar(id).is_some(),
                Some(HeapObj::LvalueElem { .. }) => true,
                _ => false,
            });
            // In-place fast path ONLY when args[0] is a writable, non-readonly, untied ScalarCell
            // holding a uniquely-owned (rc == 1) ASCII HeapObj::Str (SE-04 / CoW isolation).
            let inner_str_id = if arg0_is_tied || vm.taint_mode != 0 {
                None
            } else {
                args[0].as_heap().and_then(|id| {
                    if vm.is_readonly(id) {
                        return None;
                    }
                    match vm.heap.get(id) {
                        Some(HeapObj::ScalarCell(inner)) => inner
                            .as_heap()
                            .filter(|&sid| vm.heap.rc_of(sid) == 1 && matches!(vm.heap.get(sid), Some(HeapObj::Str(_)))),
                        _ => None,
                    }
                })
            };
            if repl_is_ascii {
                if let Some(sid) = inner_str_id {
                    let is_ascii = matches!(vm.heap.get(sid), Some(HeapObj::Str(s)) if s.is_ascii());
                    if is_ascii {
                        let max_str_bytes = vm.budget.max_str_bytes;
                        let (slice_opt, oc, nc) = {
                            let Some(HeapObj::Str(ref mut existing)) = vm.heap.get_mut(sid) else {
                                unreachable!()
                            };
                            let oc = existing.capacity();
                            let total = existing.len() as i64;
                            let start_raw = if offset_arg < 0 { total + offset_arg } else { offset_arg };
                            let end_raw = match len_arg {
                                Some(len) if len < 0 => total + len,
                                Some(len) => start_raw + len,
                                None => total,
                            };
                            if offset_arg > total || (start_raw < 0 && end_raw < 0) {
                                return Err(vm.err_at("substr outside of string"));
                            }
                            let start = start_raw.clamp(0, total) as usize;
                            let end = end_raw.clamp(start as i64, total) as usize;
                            let new_len = existing
                                .len()
                                .saturating_sub(end - start)
                                .checked_add(repl_len)
                                .ok_or_else(|| "Out of memory during string extend\n".to_owned())?;
                            if new_len > max_str_bytes {
                                return Err("Out of memory during string extend\n".to_owned());
                            }
                            if new_len > existing.capacity() {
                                existing
                                    .try_reserve(new_len - existing.len())
                                    .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                            }
                            let slice_opt = if ctx == Context::Void {
                                None
                            } else if let Some(ss) = Value::from_small_str(&existing[start..end]) {
                                Some(Ok(ss))
                            } else {
                                Some(Err(existing[start..end].to_owned()))
                            };
                            if repl_len == end - start {
                                unsafe {
                                    existing.as_bytes_mut()[start..end].copy_from_slice(repl_str.as_bytes());
                                }
                            } else {
                                existing.replace_range(start..end, repl_str);
                            }
                            (slice_opt, oc, existing.capacity())
                        };
                        vm.heap.update_str_bytes(oc, nc);
                        return match slice_opt {
                            None => Ok(Value::UNDEF),
                            Some(Ok(ss)) => Ok(ss),
                            Some(Err(s)) => Ok(vm.heap.alloc_str(s)),
                        };
                    }
                }
            }

            let (target_val, target_owned) = if arg0_is_tied {
                read_lvalue_arg_maybe_tied(vm, args[0])?
            } else {
                (read_lvalue_slot(vm, args[0]), false)
            };
            let target_is_utf8 = crate::stdlib::is_utf8_flagged(vm, target_val);
            let target_tainted = vm.taint_mode != 0 && vm.is_value_tainted(target_val);
            let mut s = if !vm.overloads.is_empty() && vm.is_overloaded(target_val) {
                vm.overload_to_perl_string(target_val)?
            } else {
                if target_val.as_ref_target(&vm.heap).is_some() {
                    warn_substr_ref_lvalue(vm);
                }
                target_val.to_perl_string(&vm.heap, &vm.interner).into_owned()
            };
            if target_owned {
                vm.heap.release(target_val);
            }
            let (byte_start, byte_end) = if s.is_ascii() {
                let total = s.len() as i64;
                let start_raw = if offset_arg < 0 { total + offset_arg } else { offset_arg };
                let end_raw = match len_arg {
                    Some(len) if len < 0 => total + len,
                    Some(len) => start_raw + len,
                    None => total,
                };
                if offset_arg > total || (start_raw < 0 && end_raw < 0) {
                    return Err(vm.err_at("substr outside of string"));
                }
                let start = start_raw.clamp(0, total) as usize;
                let end = end_raw.clamp(start as i64, total) as usize;
                (start, end)
            } else {
                let has_ext = s.contains(EXT_UTF8_PREFIX);
                let total = if has_ext {
                    perl_str_char_len(&s) as i64
                } else {
                    s.chars().count() as i64
                };
                let start_raw = if offset_arg < 0 { total + offset_arg } else { offset_arg };
                let end_raw = match len_arg {
                    Some(len) if len < 0 => total + len,
                    Some(len) => start_raw + len,
                    None => total,
                };
                if offset_arg > total || (start_raw < 0 && end_raw < 0) {
                    return Err(vm.err_at("substr outside of string"));
                }
                let start_c = start_raw.clamp(0, total) as usize;
                let end_c = end_raw.clamp(start_c as i64, total) as usize;
                let bs = if has_ext {
                    perl_char_byte_offset(&s, start_c)
                } else {
                    s.char_indices().nth(start_c).map(|(b, _)| b).unwrap_or(s.len())
                };
                let be = if end_c == start_c {
                    bs
                } else if has_ext {
                    bs + perl_char_byte_offset(&s[bs..], end_c - start_c)
                } else {
                    s[bs..]
                        .char_indices()
                        .nth(end_c - start_c)
                        .map(|(b, _)| bs + b)
                        .unwrap_or(s.len())
                };
                (bs, be)
            };
            let new_len = s
                .len()
                .saturating_sub(byte_end - byte_start)
                .checked_add(repl_str.len())
                .ok_or_else(|| "Out of memory during string extend\n".to_owned())?;
            vm.check_str_budget(new_len)?;
            if new_len > s.capacity() {
                s.try_reserve(new_len - s.len())
                    .map_err(|_| "Out of memory during string extend\n".to_owned())?;
            }
            let slice = if ctx == Context::Void {
                String::new()
            } else {
                s[byte_start..byte_end].to_owned()
            };
            s.replace_range(byte_start..byte_end, repl_str);
            let res_utf8 = target_is_utf8 || repl_is_utf8 || s.chars().any(|c| (c as u32) > 0xFF);
            let is_writable_lvalue = args[0].as_heap().is_some_and(|id| {
                matches!(
                    vm.heap.get(id),
                    Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. })
                )
            });
            if !is_writable_lvalue {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            if let Some(id) = args[0].as_heap() {
                match vm.heap.get(id) {
                    Some(HeapObj::ScalarCell(_)) | Some(HeapObj::LvalueElem { .. }) => {
                        let mut nv = if res_utf8 {
                            let sid = vm.heap.alloc(HeapObj::Str(s));
                            let v = Value::from_heap(sid);
                            crate::stdlib::mark_utf8_str_val(vm, v);
                            v
                        } else {
                            vm.heap.alloc_str(s)
                        };
                        if target_tainted || (vm.taint_mode != 0 && args.iter().any(|&a| vm.is_value_tainted(a))) {
                            let tv = vm.taint_value(nv);
                            vm.heap.release(nv);
                            nv = tv;
                        }
                        let write_res = if arg0_is_tied {
                            vm.write_lvalue_target(args[0], nv)
                        } else {
                            write_lvalue_slot(vm, args[0], nv)
                        };
                        vm.heap.release(nv);
                        write_res?;
                    }
                    _ => {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                }
            }
            let mut slice_val = vm.heap.alloc_str(slice);
            if target_tainted || (vm.taint_mode != 0 && args.iter().any(|&a| vm.is_value_tainted(a))) {
                let tv = vm.taint_value(slice_val);
                vm.heap.release(slice_val);
                slice_val = tv;
            }
            Ok(slice_val)
        }
        BuiltinId::Index => {
            if is_cur_bytes_mode(vm) {
                return crate::stdlib::bytes_index(vm, args, ctx);
            }
            if args.len() < 2 {
                return Ok(Value::from_i48_unchecked(-1));
            }
            let hay_ov = if args[0].is_heap() && !vm.overloads.is_empty() {
                Some(vm.overload_to_perl_string(args[0])?)
            } else {
                None
            };
            let needle_ov = if args[1].is_heap() && !vm.overloads.is_empty() {
                Some(vm.overload_to_perl_string(args[1])?)
            } else {
                None
            };
            let pos = if let Some(&pv) = args.get(2) {
                let raw = if !vm.overloads.is_empty() && vm.is_overloaded(pv) {
                    let f = vm.overload_to_f64(pv)?;
                    if f.is_finite() { f.trunc() as i64 } else { 0 }
                } else {
                    pv.to_i64(&vm.heap)
                };
                raw.max(0) as usize
            } else {
                0
            };
            let hay_ascii = if hay_ov.is_some() {
                None
            } else {
                args[0].as_heap().and_then(|sid| vm.heap.str_is_ascii(sid))
            };
            let hay_cow;
            let hay: &str = match &hay_ov {
                Some(s) => s.as_str(),
                None => {
                    hay_cow = args[0].to_perl_string(&vm.heap, &vm.interner);
                    &hay_cow
                }
            };
            let needle_cow;
            let needle: &str = match &needle_ov {
                Some(s) => s.as_str(),
                None => {
                    needle_cow = args[1].to_perl_string(&vm.heap, &vm.interner);
                    &needle_cow
                }
            };
            if hay_ascii.unwrap_or_else(|| hay.is_ascii()) {
                let byte_pos = pos.min(hay.len());
                return match hay[byte_pos..].find(needle) {
                    Some(rel) => Ok(Value::from_i48_unchecked((byte_pos + rel) as i64)),
                    None => Ok(Value::from_i48_unchecked(-1)),
                };
            }
            let has_ext = hay.contains(EXT_UTF8_PREFIX);
            let byte_pos = if has_ext {
                perl_char_byte_offset(hay, pos)
            } else {
                hay.char_indices().nth(pos).map(|(b, _)| b).unwrap_or(hay.len())
            };
            match hay[byte_pos..].find(needle) {
                Some(rel) => {
                    let abs = byte_pos + rel;
                    let char_idx = if has_ext {
                        perl_str_char_len(&hay[..abs]) as i64
                    } else {
                        hay[..abs].chars().count() as i64
                    };
                    Ok(Value::from_i48_unchecked(char_idx))
                }
                None => Ok(Value::from_i48_unchecked(-1)),
            }
        }
        BuiltinId::Rindex => {
            if is_cur_bytes_mode(vm) {
                return crate::stdlib::bytes_rindex(vm, args, ctx);
            }
            if args.len() < 2 {
                return Ok(Value::from_i48_unchecked(-1));
            }
            let hay_ov = if args[0].is_heap() && !vm.overloads.is_empty() {
                Some(vm.overload_to_perl_string(args[0])?)
            } else {
                None
            };
            let needle_ov = if args[1].is_heap() && !vm.overloads.is_empty() {
                Some(vm.overload_to_perl_string(args[1])?)
            } else {
                None
            };
            let limit_raw = if let Some(&v) = args.get(2) {
                let raw = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                    let f = vm.overload_to_f64(v)?;
                    if f.is_finite() { f.trunc() as i64 } else { 0 }
                } else {
                    v.to_i64(&vm.heap)
                };
                Some(raw)
            } else {
                None
            };
            let hay_cow;
            let hay: &str = match &hay_ov {
                Some(s) => s.as_str(),
                None => {
                    hay_cow = args[0].to_perl_string(&vm.heap, &vm.interner);
                    &hay_cow
                }
            };
            let needle_cow;
            let needle: &str = match &needle_ov {
                Some(s) => s.as_str(),
                None => {
                    needle_cow = args[1].to_perl_string(&vm.heap, &vm.interner);
                    &needle_cow
                }
            };
            let limit_chars = if let Some(raw) = limit_raw {
                if raw < 0 {
                    return Ok(Value::from_i48_unchecked(if needle.is_empty() { 0 } else { -1 }));
                }
                Some(raw as usize)
            } else {
                None
            };
            if hay.is_ascii() && needle.is_ascii() {
                let search_end = limit_chars
                    .map(|lc| lc.saturating_add(needle.len()).min(hay.len()))
                    .unwrap_or(hay.len());
                return match hay[..search_end].rfind(needle) {
                    Some(abs) => Ok(Value::from_i48_unchecked(abs as i64)),
                    None => Ok(Value::from_i48_unchecked(-1)),
                };
            }
            let has_ext = hay.contains(EXT_UTF8_PREFIX);
            let search_end = if let Some(lc) = limit_chars {
                let n_chars = if needle.contains(EXT_UTF8_PREFIX) {
                    perl_str_char_len(needle)
                } else {
                    needle.chars().count()
                };
                if has_ext {
                    perl_char_byte_offset(hay, lc + n_chars)
                } else {
                    hay.char_indices()
                        .nth(lc + n_chars)
                        .map(|(b, _)| b)
                        .unwrap_or(hay.len())
                }
            } else {
                hay.len()
            };
            match hay[..search_end].rfind(needle) {
                Some(abs) => {
                    let char_idx = if has_ext {
                        perl_str_char_len(&hay[..abs]) as i64
                    } else {
                        hay[..abs].chars().count() as i64
                    };
                    Ok(Value::from_i48_unchecked(char_idx))
                }
                None => Ok(Value::from_i48_unchecked(-1)),
            }
        }
        BuiltinId::Lc => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let res = case_convert_builtin(vm, v, "lc", 0);
            if owned {
                vm.heap.release(v);
            }
            res
        }
        BuiltinId::Fc => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let res = case_convert_builtin(vm, v, "fc", 1);
            if owned {
                vm.heap.release(v);
            }
            res
        }
        BuiltinId::Uc => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let res = case_convert_builtin(vm, v, "uc", 2);
            if owned {
                vm.heap.release(v);
            }
            res
        }
        BuiltinId::Lcfirst => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let res = case_convert_builtin(vm, v, "lcfirst", 3);
            if owned {
                vm.heap.release(v);
            }
            res
        }
        BuiltinId::Ucfirst => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let res = case_convert_builtin(vm, v, "ucfirst", 4);
            if owned {
                vm.heap.release(v);
            }
            res
        }
        BuiltinId::Chr => {
            if is_cur_bytes_mode(vm) {
                return crate::stdlib::bytes_chr(vm, args, ctx);
            }
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let out = (|| -> VmResult<Value> {
                let res = if let Some(n) = v.as_inline_int() {
                    if n < 0 {
                        vm.heap.alloc_str("\u{FFFD}".to_owned())
                    } else if let Some(ch) = u32::try_from(n as u64).ok().and_then(char::from_u32) {
                        vm.heap.alloc_str(ch.to_string())
                    } else {
                        vm.heap.alloc_str(format!("{}{:x}{}", EXT_UTF8_PREFIX, n as u64, EXT_UTF8_SUFFIX))
                    }
                } else if let Some(n128) = v.as_exact_i128(&vm.heap) {
                    if n128 < 0 {
                        vm.heap.alloc_str("\u{FFFD}".to_owned())
                    } else if let Ok(u) = u64::try_from(n128) {
                        if let Some(ch) = u32::try_from(u).ok().and_then(char::from_u32) {
                            vm.heap.alloc_str(ch.to_string())
                        } else {
                            vm.heap.alloc_str(format!("{}{:x}{}", EXT_UTF8_PREFIX, u, EXT_UTF8_SUFFIX))
                        }
                    } else {
                        vm.heap.alloc_str(format!("{}{:x}{}", EXT_UTF8_PREFIX, u64::MAX, EXT_UTF8_SUFFIX))
                    }
                } else {
                    let fval = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                        vm.overload_to_f64(v)?
                    } else {
                        v.to_f64(&vm.heap)
                    };
                    if fval.is_nan() || fval.is_infinite() {
                        let label = if fval.is_nan() {
                            "NaN"
                        } else if fval.is_sign_negative() {
                            "-Inf"
                        } else {
                            "Inf"
                        };
                        return Err(format!(
                            "Cannot chr {} at {} line {}.\n",
                            label,
                            vm.current_file(),
                            vm.current_line()
                        ));
                    }
                    if fval < 0.0 {
                        vm.heap.alloc_str("\u{FFFD}".to_owned())
                    } else {
                        let u = fval as u64;
                        if let Some(ch) = u32::try_from(u).ok().and_then(char::from_u32) {
                            vm.heap.alloc_str(ch.to_string())
                        } else {
                            vm.heap.alloc_str(format!("{}{:x}{}", EXT_UTF8_PREFIX, u, EXT_UTF8_SUFFIX))
                        }
                    }
                };
                Ok(maybe_taint_result(vm, res, &[v]))
            })();
            if owned {
                vm.heap.release(v);
            }
            out
        }
        BuiltinId::Ord => {
            if is_cur_bytes_mode(vm) {
                return crate::stdlib::bytes_ord(vm, args, ctx);
            }
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let out = (|| -> VmResult<Value> {
                if let Some((b, l)) = v.as_small_str() {
                    if l == 0 {
                        return Ok(Value::ZERO);
                    }
                    if b[0] < 0x80 {
                        return Ok(Value::from_i48_unchecked(b[0] as i64));
                    }
                }
                let s_cow = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                    std::borrow::Cow::Owned(vm.overload_to_perl_string(v)?)
                } else {
                    v.to_perl_string(&vm.heap, &vm.interner)
                };
                let s = s_cow.as_ref();
                if let Some((cp, _)) = parse_ext_utf8_sentinel(s) {
                    return Ok(Value::from_i128(cp as i128, &mut vm.heap));
                }
                let code = s
                    .chars()
                    .next()
                    .map(|c| c as i64)
                    .unwrap_or(0);
                Ok(Value::from_i48_unchecked(code))
            })();
            if owned {
                vm.heap.release(v);
            }
            out
        }
        BuiltinId::Hex => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let out = (|| -> VmResult<Value> {
                let s_cow = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                    std::borrow::Cow::Owned(vm.overload_to_perl_string(v)?)
                } else {
                    v.to_perl_string(&vm.heap, &vm.interner)
                };
                let s = s_cow.as_ref();
                if s.chars().any(|c| (c as u32) > 0xFF) {
                    return Err("Wide character in hex\n".to_owned());
                }
                let s = s.trim_start();
                let rest = s
                    .strip_prefix("0x")
                    .or_else(|| s.strip_prefix("0X"))
                    .or_else(|| s.strip_prefix('x'))
                    .or_else(|| s.strip_prefix('X'))
                    .unwrap_or(s);
                let rest = rest.strip_prefix('_').unwrap_or(rest);
                let mut acc_u64: u64 = 0;
                let mut acc_f64: f64 = 0.0;
                let mut overflowed = false;
                for ch in rest.chars() {
                    if ch == '_' {
                        continue;
                    }
                    let Some(d) = ch.to_digit(16) else {
                        break;
                    };
                    if !overflowed {
                        if let Some(m) = acc_u64.checked_mul(16).and_then(|v| v.checked_add(d as u64)) {
                            acc_u64 = m;
                        } else {
                            overflowed = true;
                            acc_f64 = (acc_u64 as f64) * 16.0 + (d as f64);
                        }
                    } else {
                        acc_f64 = acc_f64 * 16.0 + (d as f64);
                    }
                }
                if overflowed {
                    Ok(vm.num_to_value(acc_f64))
                } else if acc_u64 <= i64::MAX as u64 {
                    Ok(Value::from_i64(acc_u64 as i64, &mut vm.heap))
                } else {
                    Ok(Value::from_i128(acc_u64 as i128, &mut vm.heap))
                }
            })();
            if owned {
                vm.heap.release(v);
            }
            out
        }
        BuiltinId::Oct => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let out = (|| -> VmResult<Value> {
                let s_cow = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                    std::borrow::Cow::Owned(vm.overload_to_perl_string(v)?)
                } else {
                    v.to_perl_string(&vm.heap, &vm.interner)
                };
                let s = s_cow.as_ref();
                if s.chars().any(|c| (c as u32) > 0xFF) {
                    return Err("Wide character in oct\n".to_owned());
                }
                let s = s.trim_start();
                let (radix, rest): (u32, &str) = if let Some(h) = s
                    .strip_prefix("0x")
                    .or_else(|| s.strip_prefix("0X"))
                    .or_else(|| s.strip_prefix('x'))
                    .or_else(|| s.strip_prefix('X'))
                {
                    (16, h)
                } else if let Some(b) = s
                    .strip_prefix("0b")
                    .or_else(|| s.strip_prefix("0B"))
                    .or_else(|| s.strip_prefix('b'))
                    .or_else(|| s.strip_prefix('B'))
                {
                    (2, b)
                } else if let Some(o) = s
                    .strip_prefix("0o")
                    .or_else(|| s.strip_prefix("0O"))
                    .or_else(|| s.strip_prefix('o'))
                    .or_else(|| s.strip_prefix('O'))
                {
                    (8, o)
                } else if let Some(o) = s.strip_prefix('0') {
                    (8, o)
                } else {
                    (8, s)
                };
                let rest = rest.strip_prefix('_').unwrap_or(rest);
                let mut acc_u64: u64 = 0;
                let mut acc_f64: f64 = 0.0;
                let mut overflowed = false;
                for ch in rest.chars() {
                    if ch == '_' {
                        continue;
                    }
                    let Some(d) = ch.to_digit(radix) else {
                        break;
                    };
                    if !overflowed {
                        if let Some(m) = acc_u64.checked_mul(radix as u64).and_then(|v| v.checked_add(d as u64)) {
                            acc_u64 = m;
                        } else {
                            overflowed = true;
                            acc_f64 = (acc_u64 as f64) * (radix as f64) + (d as f64);
                        }
                    } else {
                        acc_f64 = acc_f64 * (radix as f64) + (d as f64);
                    }
                }
                if overflowed {
                    Ok(vm.num_to_value(acc_f64))
                } else if acc_u64 <= i64::MAX as u64 {
                    Ok(Value::from_i64(acc_u64 as i64, &mut vm.heap))
                } else {
                    Ok(Value::from_i128(acc_u64 as i128, &mut vm.heap))
                }
            })();
            if owned {
                vm.heap.release(v);
            }
            out
        }
        BuiltinId::Reverse => {
            // In-place array reversal `@a = reverse @a` (signaled via fh_val = Some(arr_container))
            if let Some(arr_v) = fh_val {
                if let Some(aid) = arr_v.as_heap() {
                    if vm.is_readonly(aid) || vm.is_readonly_match_array(aid) {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    if let Some(tie_obj) = vm.tied_arrays.get_live(aid, &vm.heap) {
                        let len = call_tied_method_opt(vm, tie_obj, SymId::FETCHSIZE, &[], Context::Scalar)
                            .transpose()?
                            .map(|v| {
                                let n = v.to_i64(&vm.heap);
                                vm.heap.release(v);
                                n.max(0) as usize
                            })
                            .unwrap_or(0);
                        for i in 0..(len / 2) {
                            let j = len - 1 - i;
                            let vi = Value::from_i48_unchecked(i as i64);
                            let vj = Value::from_i48_unchecked(j as i64);
                            let ex_i = call_tied_method_opt(vm, tie_obj, SymId::EXISTS_METHOD, &[vi], Context::Scalar)
                                .transpose()?
                                .map(|v| {
                                    let t = v.is_truthy(&vm.heap);
                                    vm.heap.release(v);
                                    t
                                })
                                .unwrap_or(true);
                            let ex_j = call_tied_method_opt(vm, tie_obj, SymId::EXISTS_METHOD, &[vj], Context::Scalar)
                                .transpose()?
                                .map(|v| {
                                    let t = v.is_truthy(&vm.heap);
                                    vm.heap.release(v);
                                    t
                                })
                                .unwrap_or(true);
                            let val_i = if ex_i {
                                call_tied_method_opt(vm, tie_obj, SymId::FETCH, &[vi], Context::Scalar)
                                    .transpose()?
                                    .unwrap_or(Value::UNDEF)
                            } else {
                                Value::UNDEF
                            };
                            let val_j = if ex_j {
                                call_tied_method_opt(vm, tie_obj, SymId::FETCH, &[vj], Context::Scalar)
                                    .transpose()?
                                    .unwrap_or(Value::UNDEF)
                            } else {
                                Value::UNDEF
                            };
                            if ex_j {
                                if let Some(r) = call_tied_method_opt(vm, tie_obj, SymId::STORE, &[vi, val_j], Context::Void) {
                                    let rv = r?;
                                    vm.heap.release(rv);
                                }
                            } else if let Some(r) = call_tied_method_opt(vm, tie_obj, SymId::DELETE_METHOD, &[vi], Context::Void) {
                                let rv = r?;
                                vm.heap.release(rv);
                            }
                            if ex_i {
                                if let Some(r) = call_tied_method_opt(vm, tie_obj, SymId::STORE, &[vj, val_i], Context::Void) {
                                    let rv = r?;
                                    vm.heap.release(rv);
                                }
                            } else if let Some(r) = call_tied_method_opt(vm, tie_obj, SymId::DELETE_METHOD, &[vj], Context::Void) {
                                let rv = r?;
                                vm.heap.release(rv);
                            }
                            vm.heap.release(val_i);
                            vm.heap.release(val_j);
                        }
                        if ctx == Context::List {
                            vm.list_buf.clear();
                            for i in 0..len {
                                let vi = Value::from_i48_unchecked(i as i64);
                                let v = call_tied_method_opt(vm, tie_obj, SymId::FETCH, &[vi], Context::Scalar)
                                    .transpose()?
                                    .unwrap_or(Value::UNDEF);
                                vm.list_buf.push(v);
                            }
                        }
                        return Ok(Value::from_i48_unchecked(len as i64));
                    }
                    if vm.is_readonly(aid) || vm.is_readonly_match_array(aid) {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    if !vm.elem_ref_cells.is_empty() {
                        let old_elems: Vec<Value> = match vm.heap.get(aid) {
                            Some(HeapObj::Array(a)) => a.clone(),
                            _ => Vec::new(),
                        };
                        vm.splice_array_elem_refs(aid, 0, &old_elems, 0);
                    }
                    if !vm.readonly_array_elems.is_empty() {
                        vm.clear_readonly_array_elems_for_array(aid);
                    }
                    let len = if let Some(HeapObj::Array(a)) = vm.heap.get_mut(aid) {
                        a.reverse();
                        a.len()
                    } else {
                        0
                    };
                    vm.reverse_deleted_array_slots(aid, len);
                    if ctx == Context::List {
                        vm.list_buf.clear();
                        let elems: Vec<Value> = match vm.heap.get(aid) {
                            Some(HeapObj::Array(a)) => a.clone(),
                            _ => Vec::new(),
                        };
                        for v in elems {
                            vm.heap.retain(v);
                            vm.list_buf.push(v);
                        }
                    }
                    return Ok(Value::from_i48_unchecked(len as i64));
                }
            }
            if ctx == Context::List {
                vm.check_arr_and_heap_budget(
                    args.len(),
                    args.len().saturating_mul(std::mem::size_of::<Value>()),
                )?;
                vm.list_buf.clear();
                vm.list_buf
                    .try_reserve(args.len())
                    .map_err(|_| "Out of memory during array extend\n".to_owned())?;
                for v in args.into_iter().rev() {
                    vm.heap.retain(v);
                    vm.list_buf.push(v);
                }
                Ok(Value::from_i48_unchecked(vm.list_buf.len() as i64))
            } else {
                if args.is_empty() {
                    let (us, us_owned) = read_underscore_maybe_tied(vm)?;
                    let out = (|| -> VmResult<Value> {
                        let s_cow = if !vm.overloads.is_empty() && vm.is_overloaded(us) {
                            std::borrow::Cow::Owned(vm.overload_to_perl_string(us)?)
                        } else {
                            us.to_perl_string(&vm.heap, &vm.interner)
                        };
                        let s = s_cow.as_ref();
                        let rev = if s.is_ascii() {
                            let mut bytes = s.as_bytes().to_vec();
                            bytes.reverse();
                            unsafe { String::from_utf8_unchecked(bytes) }
                        } else {
                            s.chars().rev().collect()
                        };
                        let res = vm.heap.alloc_str(rev);
                        Ok(maybe_taint_result(vm, res, &[us]))
                    })();
                    if us_owned {
                        vm.heap.release(us);
                    }
                    return out;
                }
                if args.len() == 1 {
                    let s_cow = if !vm.overloads.is_empty() && vm.is_overloaded(args[0]) {
                        std::borrow::Cow::Owned(vm.overload_to_perl_string(args[0])?)
                    } else {
                        args[0].to_perl_string(&vm.heap, &vm.interner)
                    };
                    let s = s_cow.as_ref();
                    let rev = if s.is_ascii() {
                        let mut bytes = s.as_bytes().to_vec();
                        bytes.reverse();
                        unsafe { String::from_utf8_unchecked(bytes) }
                    } else {
                        s.chars().rev().collect()
                    };
                    let res = vm.heap.alloc_str(rev);
                    return Ok(maybe_taint_result(vm, res, &args));
                }
                let max_bytes = vm.effective_str_budget();
                let mut joined = String::new();
                for &a in &args {
                    let part = if !vm.overloads.is_empty() && vm.is_overloaded(a) {
                        std::borrow::Cow::Owned(vm.overload_to_perl_string(a)?)
                    } else {
                        a.to_perl_string(&vm.heap, &vm.interner)
                    };
                    if joined.len().saturating_add(part.len()) > max_bytes {
                        return Err("Out of memory during string extend\n".to_owned());
                    }
                    joined
                        .try_reserve(part.len())
                        .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                    joined.push_str(&part);
                }
                let rev = if joined.is_ascii() {
                    let mut bytes = joined.into_bytes();
                    bytes.reverse();
                    String::from_utf8(bytes).unwrap_or_default()
                } else {
                    joined.chars().rev().collect()
                };
                let res = vm.heap.alloc_str(rev);
                Ok(maybe_taint_result(vm, res, &args))
            }
        }
        BuiltinId::Join => {
            if vm.taint_mode != 0 && args.iter().any(|&a| vm.is_value_tainted(a)) {
                vm.taint_latch = true;
            }
            if args.is_empty() {
                return Ok(vm.heap.alloc_str(String::new()));
            }
            let (sep_val, sep_owned) = read_lvalue_arg_maybe_tied(vm, args[0])?;
            let sep_tainted = vm.taint_mode != 0 && vm.is_value_tainted(sep_val);
            if sep_tainted {
                vm.taint_latch = true;
            }
            let sep_res = if !vm.overloads.is_empty() && vm.is_overloaded(sep_val) {
                vm.overload_to_perl_string(sep_val)
            } else {
                if !sep_val.is_defined(&vm.heap) {
                    let warn_on = (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::UNINITIALIZED) != 0
                        || vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap);
                    if warn_on {
                        let msg = vm.err_at("Use of uninitialized value in join or string");
                        let _ = vm.emit_runtime_warning(msg);
                    }
                }
                Ok(sep_val.to_perl_string(&vm.heap, &vm.interner).into_owned())
            };
            if sep_owned {
                vm.heap.release(sep_val);
            }
            let sep = sep_res?;
            let elems = &args[1..];
            if elems.is_empty() {
                let res = vm.heap.alloc_str(String::new());
                let res = maybe_taint_result(vm, res, &args);
                return Ok(if sep_tainted { taint_fresh_str(vm, res) } else { res });
            }
            if (!vm.heap.qr_code_closures.is_empty()
                || vm.qr_interp_closures.as_ref().is_some_and(|m| !m.is_empty()))
                && vm.is_current_call_regex_interp_dst()
                && elems.iter().any(|&v| {
                    if vm.val_has_qr_closures(v) {
                        return true;
                    }
                    if let Some(cid) = v.as_heap() {
                        if let Some(HeapObj::ScalarCell(inner)) = vm.heap.get(cid) {
                            return vm.val_has_qr_closures(*inner);
                        }
                    }
                    false
                })
            {
                let sep_v = vm.heap.alloc_str(sep);
                let mut parts: Vec<Value> = Vec::with_capacity(elems.len() * 2);
                let mut owned_parts: Vec<Value> = Vec::new();
                for (idx, &v) in elems.iter().enumerate() {
                    if idx > 0 {
                        parts.push(sep_v);
                    }
                    let (ev, ev_owned) = match read_lvalue_arg_maybe_tied(vm, v) {
                        Ok(x) => x,
                        Err(e) => {
                            vm.heap.release(sep_v);
                            for ov in owned_parts {
                                vm.heap.release(ov);
                            }
                            return Err(e);
                        }
                    };
                    if ev_owned {
                        owned_parts.push(ev);
                    }
                    parts.push(ev);
                }
                let res = vm.concat_with_qr_closures_cold(&parts);
                vm.heap.release(sep_v);
                for ov in owned_parts {
                    vm.heap.release(ov);
                }
                let res = res?;
                let res = maybe_taint_result(vm, res, &args);
                return Ok(if sep_tainted { taint_fresh_str(vm, res) } else { res });
            }
            let mut est = elems
                .len()
                .saturating_sub(1)
                .checked_mul(sep.len())
                .ok_or_else(|| "Out of memory during string extend\n".to_owned())?;
            for &v in elems {
                let piece_est = if let Some((_, l)) = v.as_small_str() {
                    l
                } else if v.is_inline_int() {
                    4
                } else if let Some(id) = v.as_heap() {
                    if let Some(HeapObj::Str(s)) = vm.heap.get(id) {
                        s.len()
                    } else {
                        0
                    }
                } else {
                    0
                };
                est = est
                    .checked_add(piece_est)
                    .ok_or_else(|| "Out of memory during string extend\n".to_owned())?;
            }
            vm.check_str_budget(est)?;
            let mut out = String::new();
            out.try_reserve(est)
                .map_err(|_| "Out of memory during string extend\n".to_owned())?;
            let warn_uninit = (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::UNINITIALIZED) != 0
                || vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap);
            for (i, &raw_v) in elems.iter().enumerate() {
                if i > 0 && !sep.is_empty() {
                    let next_len = out
                        .len()
                        .checked_add(sep.len())
                        .ok_or_else(|| "Out of memory during string extend\n".to_owned())?;
                    vm.check_str_budget(next_len)?;
                    if out.capacity() - out.len() < sep.len() {
                        out.try_reserve(sep.len())
                            .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                    }
                    out.push_str(&sep);
                }
                let mut owned_v = false;
                let v = if let Some(cid) = raw_v.as_heap().filter(|&id| matches!(vm.heap.get(id), Some(HeapObj::ScalarCell(_)))) {
                    owned_v = true;
                    vm.read_cell_maybe_tied(cid)?
                } else {
                    raw_v
                };
                if !v.is_defined(&vm.heap) {
                    if warn_uninit {
                        let msg = vm.err_at("Use of uninitialized value in join or string");
                        let _ = vm.emit_runtime_warning(msg);
                    }
                    if owned_v {
                        vm.heap.release(v);
                    }
                    continue;
                }
                let push_checked = |out: &mut String, piece: &str, max_bytes: usize| -> VmResult<()> {
                    let next_len = out
                        .len()
                        .checked_add(piece.len())
                        .ok_or_else(|| "Out of memory during string extend\n".to_owned())?;
                    if next_len > max_bytes {
                        return Err("Out of memory during string extend\n".to_owned());
                    }
                    if out.capacity() - out.len() < piece.len() {
                        out.try_reserve(piece.len())
                            .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                    }
                    out.push_str(piece);
                    Ok(())
                };
                let max_bytes = vm.budget.max_str_bytes;
                let push_res: VmResult<()> = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                    match vm.overload_to_perl_string(v) {
                        Ok(s) => push_checked(&mut out, &s, max_bytes),
                        Err(e) => Err(e),
                    }
                } else if let Some((b, l)) = v.as_small_str() {
                    push_checked(&mut out, unsafe { std::str::from_utf8_unchecked(&b[..l]) }, max_bytes)
                } else if let Some(n) = v.as_inline_int() {
                    if (0..10).contains(&n) {
                        let buf = [b'0' + n as u8];
                        push_checked(&mut out, unsafe { std::str::from_utf8_unchecked(&buf) }, max_bytes)
                    } else {
                        let ns = n.to_string();
                        push_checked(&mut out, &ns, max_bytes)
                    }
                } else if let Some(id) = v.as_heap() {
                    if let Some(HeapObj::Str(s)) = vm.heap.get(id) {
                        push_checked(&mut out, s, max_bytes)
                    } else {
                        push_checked(&mut out, &v.to_perl_string(&vm.heap, &vm.interner), max_bytes)
                    }
                } else {
                    push_checked(&mut out, &v.to_perl_string(&vm.heap, &vm.interner), max_bytes)
                };
                if owned_v {
                    vm.heap.release(v);
                }
                push_res?;
            }
            let res = vm.heap.alloc_str(out);
            let res = maybe_taint_result(vm, res, &args);
            Ok(if sep_tainted { taint_fresh_str(vm, res) } else { res })
        }
        BuiltinId::Split => {
            let pat_val = args.first().copied();
            let (str_val, str_owned) = if let Some(&v) = args.get(1) {
                (v, false)
            } else {
                read_underscore_maybe_tied(vm)?
            };
            let split_res = (|| -> VmResult<Value> {
            let (limit, limit_tainted) = if let Some(&lv) = args.get(2) {
                let lt = vm.taint_mode != 0 && vm.is_value_tainted(lv);
                if !vm.overloads.is_empty() && vm.is_overloaded(lv) {
                    let (f, ot) = arg_to_f64_tainted(vm, lv)?;
                    let n = if f.is_finite() { f.trunc() as i64 } else { 0 };
                    (n, lt || ot)
                } else {
                    (lv.to_i64(&vm.heap), lt)
                }
            } else {
                (0, false)
            };
            let mut split_tainted = vm.taint_mode != 0
                && (vm.is_value_tainted(str_val)
                    || pat_val.is_some_and(|p| vm.is_value_tainted(p))
                    || limit_tainted);
            let has_ov_arg = !vm.overloads.is_empty()
                && (vm.is_overloaded(str_val) || pat_val.is_some_and(|p| vm.is_overloaded(p)));

            // Zero-intermediate-Vec fast path for `split('', $s)` / `split(//, $s)` and `split(' ', $_)`!
            if !split_tainted && !has_ov_arg {
            if let Some(pv) = pat_val {
                let is_empty_pat = pv
                    .as_small_str()
                    .map(|(_, l)| l == 0)
                    .unwrap_or_else(|| {
                        if let Some(id) = pv.as_heap() {
                            match vm.heap.get(id) {
                                Some(HeapObj::Str(s)) => s.is_empty(),
                                Some(HeapObj::Regex(r)) => r.pattern.is_empty(),
                                _ => false,
                            }
                        } else {
                            false
                        }
                    });
                if is_empty_pat && limit == 0 {
                    vm.list_buf.clear();
                    if is_cur_bytes_mode(vm) {
                        let s = str_val.to_perl_string(&vm.heap, &vm.interner).into_owned();
                        let is_u = crate::stdlib::is_utf8_flagged(vm, str_val);
                        let raw = perl_str_to_raw_bytes(&s, is_u);
                        let count = raw.len() as i64;
                        if ctx == Context::List {
                            vm.check_arr_and_heap_budget(
                                raw.len(),
                                raw.len().saturating_mul(std::mem::size_of::<Value>()),
                            )?;
                            vm.list_buf
                                .try_reserve(raw.len())
                                .map_err(|_| "Out of memory during array extend\n".to_owned())?;
                            for &b in &raw {
                                let ch = b as char;
                                let mut u = [0u8; 4];
                                let enc = ch.encode_utf8(&mut u);
                                vm.list_buf.push(unsafe { Value::from_small_bytes_unchecked(enc.as_bytes()) });
                            }
                        }
                        return Ok(Value::from_i48_unchecked(count));
                    }
                    if let Some((b, l)) = str_val.as_small_str() {
                        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
                        let mut count = 0i64;
                        if s.is_ascii() {
                            for &ch in &b[..l] {
                                count += 1;
                                if ctx == Context::List {
                                    vm.list_buf.push(unsafe { Value::from_small_bytes_unchecked(&[ch]) });
                                }
                            }
                        } else {
                            for ch in s.chars() {
                                count += 1;
                                if ctx == Context::List {
                                    let mut u = [0u8; 4];
                                    let enc = ch.encode_utf8(&mut u);
                                    vm.list_buf.push(unsafe { Value::from_small_bytes_unchecked(enc.as_bytes()) });
                                }
                            }
                        }
                        return Ok(Value::from_i48_unchecked(count));
                    }
                    if let Some(sid) = str_val.as_heap() {
                        if let Some(st) = vm.heap.str_encoding_state(sid) {
                            if let Some(HeapObj::Str(s)) = vm.heap.get(sid) {
                                let mut count = 0i64;
                                if st == 1 {
                                    let bytes = s.as_bytes();
                                    count = bytes.len() as i64;
                                    if ctx == Context::List {
                                        let blen = bytes.len();
                                        if blen > vm.budget.max_arr_len {
                                            return Err("Out of memory during array extend\n".to_owned());
                                        }
                                        if vm.heap.max_heap_bytes != 0
                                            && vm
                                                .heap
                                                .estimated_heap_bytes()
                                                .saturating_add(blen.saturating_mul(std::mem::size_of::<Value>()))
                                                > vm.heap.max_heap_bytes
                                        {
                                            return Err("Out of memory: heap byte limit exceeded\n".to_owned());
                                        }
                                        vm.list_buf
                                            .try_reserve(blen)
                                            .map_err(|_| "Out of memory during array extend\n".to_owned())?;
                                        for &ch in bytes {
                                            vm.list_buf.push(unsafe { Value::from_small_bytes_unchecked(&[ch]) });
                                        }
                                    }
                                } else {
                                    let max_arr = vm.budget.max_arr_len;
                                    let max_heap = vm.heap.max_heap_bytes;
                                    let base_heap = vm.heap.estimated_heap_bytes();
                                    for ch in s.chars() {
                                        count += 1;
                                        if ctx == Context::List {
                                            let c = count as usize;
                                            if c > max_arr {
                                                return Err("Out of memory during array extend\n".to_owned());
                                            }
                                            if max_heap != 0
                                                && base_heap.saturating_add(c.saturating_mul(std::mem::size_of::<Value>()))
                                                    > max_heap
                                            {
                                                return Err("Out of memory: heap byte limit exceeded\n".to_owned());
                                            }
                                            let mut u = [0u8; 4];
                                            let enc = ch.encode_utf8(&mut u);
                                            vm.list_buf.push(unsafe { Value::from_small_bytes_unchecked(enc.as_bytes()) });
                                        }
                                    }
                                }
                                return Ok(Value::from_i48_unchecked(count));
                            }
                        }
                    }
                    let (text, text_ov_tainted) = arg_to_pathname_tainted(vm, str_val)?;
            let _ = text_ov_tainted;
                    let mut count = 0i64;
                    if ctx != Context::List {
                        for _ in text.chars() {
                            vm.charge_mctx_steps(1)?;
                            count += 1;
                        }
                        return Ok(Value::from_i48_unchecked(count));
                    }
                    for ch in text.chars() {
                        vm.charge_mctx_steps(1)?;
                        count += 1;
                        let c = count as usize;
                        vm.check_arr_and_heap_budget(
                            c,
                            c.saturating_mul(std::mem::size_of::<Value>()),
                        )?;
                        let mut u = [0u8; 4];
                        let enc = ch.encode_utf8(&mut u);
                        vm.list_buf.push(unsafe { Value::from_small_bytes_unchecked(enc.as_bytes()) });
                    }
                    return Ok(Value::from_i48_unchecked(count));
                }
                if is_empty_pat && limit != 0 {
                    let (text, text_ov_tainted) = arg_to_pathname_tainted(vm, str_val)?;
            let _ = text_ov_tainted;
                    vm.list_buf.clear();
                    if text.is_empty() {
                        return Ok(Value::ZERO);
                    }
                    if ctx != Context::List {
                        let mut n_chars = 0usize;
                        let max_needed = if limit > 0 { limit as usize } else { usize::MAX };
                        for _ in text.chars() {
                            vm.charge_mctx_steps(1)?;
                            n_chars += 1;
                            if limit > 0 && n_chars >= max_needed {
                                break;
                            }
                        }
                        let count = if limit < 0 {
                            n_chars.saturating_add(1)
                        } else {
                            n_chars.saturating_add(1).min(limit as usize)
                        };
                        return Ok(Value::from_i48_unchecked(count as i64));
                    }
                    let mut spans: Vec<(usize, usize)> = Vec::new();
                    let mut str_bytes: usize = 0;
                    if limit < 0 {
                        for (bi, ch) in text.char_indices() {
                            vm.charge_mctx_steps(1)?;
                            let nl = spans.len().saturating_add(1);
                            vm.check_arr_and_heap_budget(
                                nl,
                                nl.saturating_mul(std::mem::size_of::<Value>()),
                            )?;
                            spans.push((bi, bi + ch.len_utf8()));
                        }
                        let nl = spans.len().saturating_add(1);
                        vm.check_arr_and_heap_budget(
                            nl,
                            nl.saturating_mul(std::mem::size_of::<Value>()),
                        )?;
                        spans.push((text.len(), text.len()));
                    } else {
                        let lim = limit as usize;
                        let mut char_iter = text.char_indices().peekable();
                        while spans.len() + 1 < lim {
                            if let Some((bi, ch)) = char_iter.next() {
                                vm.charge_mctx_steps(1)?;
                                let nl = spans.len().saturating_add(1);
                                vm.check_arr_and_heap_budget(
                                    nl,
                                    nl.saturating_mul(std::mem::size_of::<Value>()),
                                )?;
                                spans.push((bi, bi + ch.len_utf8()));
                            } else {
                                break;
                            }
                        }
                        if let Some(&(bi, _)) = char_iter.peek() {
                            let tail_len = text.len() - bi;
                            if tail_len > 6 {
                                str_bytes = str_bytes.saturating_add(tail_len);
                            }
                            let nl = spans.len().saturating_add(1);
                            vm.check_arr_and_heap_budget(
                                nl,
                                nl.saturating_mul(std::mem::size_of::<Value>())
                                    .saturating_add(str_bytes),
                            )?;
                            spans.push((bi, text.len()));
                        } else if spans.len() < lim {
                            spans.push((text.len(), text.len()));
                        }
                    }
                    let count = spans.len() as i64;
                    vm.check_arr_and_heap_budget(
                        spans.len(),
                        spans
                            .len()
                            .saturating_mul(std::mem::size_of::<Value>())
                            .saturating_add(str_bytes),
                    )?;
                    for (s, e) in spans {
                        let sv = vm.heap.alloc_str_val(&text[s..e]);
                        vm.list_buf.push(sv);
                    }
                    return Ok(Value::from_i48_unchecked(count));
                }
                let is_space = pv
                    .as_small_str()
                    .map(|(b, l)| l == 1 && b[0] == b' ')
                    .unwrap_or_else(|| pv.to_perl_string(&vm.heap, &vm.interner) == " ");
                if is_space && limit == 0 {
                    vm.list_buf.clear();
                    let mut stack_buf = [0u8; 512];
                    let stack_len: Option<usize> = str_val.as_heap().and_then(|id| {
                        if let Some(HeapObj::Str(s)) = vm.heap.get(id) {
                            if s.len() <= 512 {
                                stack_buf[..s.len()].copy_from_slice(s.as_bytes());
                                return Some(s.len());
                            }
                        }
                        None
                    });
                    if let Some(sl) = stack_len {
                        let text = unsafe { std::str::from_utf8_unchecked(&stack_buf[..sl]) };
                        let mut count = 0i64;
                        for tok in text.split_whitespace() {
                            vm.charge_mctx_steps(1)?;
                            count += 1;
                            if ctx == Context::List {
                                let sv = vm.heap.alloc_str_val(tok);
                                vm.list_buf.push(sv);
                            }
                        }
                        return Ok(Value::from_i48_unchecked(count));
                    }
                    let (text, text_ov_tainted) = arg_to_pathname_tainted(vm, str_val)?;
            let _ = text_ov_tainted;
                    let mut count = 0i64;
                    for tok in text.split_whitespace() {
                        vm.charge_mctx_steps(1)?;
                        count += 1;
                        if ctx == Context::List {
                            let c = count as usize;
                            let extra = c
                                .saturating_mul(std::mem::size_of::<Value>())
                                .saturating_add(if tok.len() > 6 { tok.len() } else { 0 });
                            vm.check_arr_and_heap_budget(c, extra)?;
                            let sv = vm.heap.alloc_str_val(tok);
                            vm.list_buf.push(sv);
                        }
                    }
                    return Ok(Value::from_i48_unchecked(count));
                }
            }
            }

            let (text, text_ov_tainted) = arg_to_pathname_tainted(vm, str_val)?;
            if vm.taint_mode != 0 && text_ov_tainted {
                split_tainted = true;
            }
            let (split_max_parts, split_max_str_bytes) = if ctx == Context::List {
                if vm.heap.max_heap_bytes != 0 {
                    let used = vm
                        .heap
                        .estimated_heap_bytes()
                        .saturating_add(vm.extra_vm_bytes());
                    let rem = vm.heap.max_heap_bytes.saturating_sub(used);
                    (
                        vm.budget
                            .max_arr_len
                            .min(rem / std::mem::size_of::<Value>().max(8)),
                        rem,
                    )
                } else {
                    (vm.budget.max_arr_len, usize::MAX)
                }
            } else {
                (usize::MAX, usize::MAX)
            };

            if ctx != Context::List {
                let count: usize = match pat_val {
                    None => {
                        if text.is_empty() {
                            0
                        } else {
                            let mut c = 0usize;
                            for _ in text.split_whitespace() {
                                vm.charge_mctx_steps(1)?;
                                c += 1;
                            }
                            c
                        }
                    }
                    Some(pv) => {
                        let is_regex_obj = pv
                            .as_blessable_or_target(&vm.heap)
                            .filter(|id| matches!(vm.heap.get(*id), Some(HeapObj::Regex(_))));
                        if let Some(id) = is_regex_obj {
                            let rx = match vm.heap.get(id) {
                                Some(HeapObj::Regex(r)) => r.clone(),
                                _ => unreachable!(),
                            };
                            if rx.has_code_eval() {
                                vm.exec_split_with_eval_cold(Some(id), None, &rx, &text, limit)?.len()
                            } else if rx.pattern == "^" && !rx.flags.multiline {
                                let mut fl = rx.flags;
                                fl.multiline = true;
                                let mrx = vm.get_or_compile_regex_cached("^", fl)?;
                                let mut mctx = vm.make_match_context();
                                let c = split_regex_count(vm, &mrx, &text, limit, &mut mctx)?;
                                if let Some(err) = mctx.oom_error.take() {
                                    return Err(err);
                                }
                                if mctx.fallback_bytes_added != 0 {
                                    vm.sync_lazy_regex_budget()?;
                                }
                                vm.charge_mctx_steps(mctx.budget.steps_used)?;
                                c
                            } else {
                                let mut mctx = vm.make_match_context();
                                let c = split_regex_count(vm, &rx, &text, limit, &mut mctx)?;
                                if let Some(err) = mctx.oom_error.take() {
                                    return Err(err);
                                }
                                if mctx.fallback_bytes_added != 0 {
                                    vm.sync_lazy_regex_budget()?;
                                }
                                vm.charge_mctx_steps(mctx.budget.steps_used)?;
                                c
                            }
                        } else {
                            let (ps, ps_tainted) = arg_to_pathname_tainted(vm, pv)?;
                            let prev_dyn_t = vm.last_dyn_regex_tainted;
                            if ps_tainted {
                                vm.last_dyn_regex_tainted = true;
                            }
                            let ps = if ps.contains("\\p{") || ps.contains("\\P{") {
                                let cur_pkg = vm.current_package();
                                let exp_res = crate::stdlib::expand_user_props(vm, &ps, false, cur_pkg);
                                vm.last_dyn_regex_tainted = prev_dyn_t;
                                exp_res?.unwrap_or(ps)
                            } else {
                                vm.last_dyn_regex_tainted = prev_dyn_t;
                                ps
                            };
                            if ps == " " {
                                if text.is_empty() {
                                    0
                                } else if limit > 0 {
                                    let trimmed = text.trim_start();
                                    let mut c = 0usize;
                                    let mut rem = trimmed;
                                    while c + 1 < limit as usize {
                                        vm.charge_mctx_steps(1)?;
                                        if let Some(ws) = rem.find(char::is_whitespace) {
                                            c += 1;
                                            rem = rem[ws..].trim_start();
                                        } else {
                                            break;
                                        }
                                    }
                                    if !rem.is_empty() {
                                        c += 1;
                                    } else if c < limit as usize
                                        && !trimmed.is_empty()
                                        && text.chars().last().is_some_and(char::is_whitespace)
                                    {
                                        c += 1;
                                    }
                                    c
                                } else if limit < 0 {
                                    let trimmed = text.trim_start();
                                    let mut c = 0usize;
                                    for _ in trimmed.split_whitespace() {
                                        vm.charge_mctx_steps(1)?;
                                        c += 1;
                                    }
                                    if !trimmed.is_empty()
                                        && text.chars().last().is_some_and(char::is_whitespace)
                                    {
                                        c += 1;
                                    }
                                    c
                                } else {
                                    let mut c = 0usize;
                                    for _ in text.split_whitespace() {
                                        vm.charge_mctx_steps(1)?;
                                        c += 1;
                                    }
                                    c
                                }
                            } else {
                                let mut fl = crate::regex_engine::RegexFlags::default();
                                if ps == "^" {
                                    fl.multiline = true;
                                }
                                let qr_interp = vm.lookup_qr_interp_full(pv, &ps);
                                let allow_re_eval = vm.current_frame_re_eval_hint()
                                    || vm.is_re_eval_trusted(None, Some(pv));
                                let pat_tainted = vm.taint_mode > 0 && ps_tainted;
                                if let Some((untrusted, compile_pat)) = qr_interp {
                                    if untrusted {
                                        if let Err(msg) = vm.check_dyn_re_eval_allowed_with_flags(
                                            &ps,
                                            fl,
                                            pat_tainted,
                                            allow_re_eval,
                                        ) {
                                            return Err(vm.err_at(&msg));
                                        }
                                    }
                                    let allow = !untrusted || allow_re_eval;
                                    vm.charge_regex_compile_steps(&compile_pat)?;
                                    let rx = std::rc::Rc::new(
                                        crate::regex_engine::CompiledRegex::compile_with_eval_opts(
                                            &compile_pat,
                                            fl,
                                            allow,
                                            true,
                                        )?,
                                    );
                                    vm.exec_split_with_eval_cold(None, Some(pv), &rx, &text, limit)?.len()
                                } else {
                                    let has_raw_eval = match vm.check_dyn_re_eval_allowed_with_flags(
                                        &ps,
                                        fl,
                                        pat_tainted,
                                        allow_re_eval,
                                    ) {
                                        Ok(b) => b,
                                        Err(msg) => return Err(vm.err_at(&msg)),
                                    };
                                    if has_raw_eval {
                                        vm.charge_regex_compile_steps(&ps)?;
                                        let rx = std::rc::Rc::new(
                                            crate::regex_engine::CompiledRegex::compile_with_eval_opts(
                                                &ps,
                                                fl,
                                                true,
                                                false,
                                            )?,
                                        );
                                        vm.exec_split_with_eval_cold(None, Some(pv), &rx, &text, limit)?.len()
                                    } else {
                                        let rx = vm.get_or_compile_regex_cached(&ps, fl)?;
                                        let mut mctx = vm.make_match_context();
                                        let c = split_regex_count(vm, &rx, &text, limit, &mut mctx)?;
                                        if let Some(err) = mctx.oom_error.take() {
                                            return Err(err);
                                        }
                                        if mctx.fallback_bytes_added != 0 {
                                            vm.sync_lazy_regex_budget()?;
                                        }
                                        vm.charge_mctx_steps(mctx.budget.steps_used)?;
                                        c
                                    }
                                }
                            }
                        }
                    }
                };
                vm.list_buf.clear();
                return Ok(Value::from_i48_unchecked(count as i64));
            }

            enum SplitOut {
                Spans(Vec<Option<(usize, usize)>>),
                Owned(Vec<Option<String>>),
            }

            let split_out: SplitOut = match pat_val {
                None => {
                    if text.is_empty() {
                        SplitOut::Spans(Vec::new())
                    } else {
                        let base = text.as_ptr() as usize;
                        let mut res = Vec::new();
                        let mut str_bytes: usize = 0;
                        for s in text.split_whitespace() {
                            vm.charge_mctx_steps(1)?;
                            if s.len() > 6 {
                                str_bytes = str_bytes.saturating_add(s.len());
                            }
                            if res.len() >= split_max_parts {
                                return Err("Out of memory during array extend\n".to_owned());
                            }
                            if str_bytes > split_max_str_bytes {
                                return Err("Out of memory: heap byte limit exceeded\n".to_owned());
                            }
                            let off = (s.as_ptr() as usize) - base;
                            res.push(Some((off, off + s.len())));
                        }
                        SplitOut::Spans(res)
                    }
                }
                Some(pv) => {
                    let is_regex_obj = pv
                        .as_blessable_or_target(&vm.heap)
                        .filter(|id| matches!(vm.heap.get(*id), Some(HeapObj::Regex(_))));
                    if let Some(id) = is_regex_obj {
                        let rx = match vm.heap.get(id) {
                            Some(HeapObj::Regex(r)) => r.clone(),
                            _ => unreachable!(),
                        };
                        if rx.has_code_eval() {
                            SplitOut::Owned(vm.exec_split_with_eval_cold(Some(id), None, &rx, &text, limit)?)
                        } else if rx.pattern == "^" && !rx.flags.multiline {
                            let mut fl = rx.flags;
                            fl.multiline = true;
                            let mrx = vm.get_or_compile_regex_cached("^", fl)?;
                            let mut mctx = vm.make_match_context();
                            let out = split_regex_spans(
                                vm,
                                &mrx,
                                &text,
                                limit,
                                &mut mctx,
                                split_max_parts,
                                split_max_str_bytes,
                            )?;
                            if let Some(err) = mctx.oom_error.take() {
                                return Err(err);
                            }
                            if mctx.fallback_bytes_added != 0 {
                                vm.sync_lazy_regex_budget()?;
                            }
                            vm.charge_mctx_steps(mctx.budget.steps_used)?;
                            SplitOut::Spans(out)
                        } else {
                            let mut mctx = vm.make_match_context();
                            let out = split_regex_spans(
                                vm,
                                &rx,
                                &text,
                                limit,
                                &mut mctx,
                                split_max_parts,
                                split_max_str_bytes,
                            )?;
                            if let Some(err) = mctx.oom_error.take() {
                                return Err(err);
                            }
                            if mctx.fallback_bytes_added != 0 {
                                vm.sync_lazy_regex_budget()?;
                            }
                            vm.charge_mctx_steps(mctx.budget.steps_used)?;
                            SplitOut::Spans(out)
                        }
                    } else {
                        let (ps, ps_tainted) = arg_to_pathname_tainted(vm, pv)?;
                        if vm.taint_mode != 0 && ps_tainted {
                            split_tainted = true;
                        }
                        let prev_dyn_t = vm.last_dyn_regex_tainted;
                        if ps_tainted {
                            vm.last_dyn_regex_tainted = true;
                        }
                        let ps = if ps.contains("\\p{") || ps.contains("\\P{") {
                            let cur_pkg = vm.current_package();
                            let exp_res = crate::stdlib::expand_user_props(vm, &ps, false, cur_pkg);
                            vm.last_dyn_regex_tainted = prev_dyn_t;
                            exp_res?.unwrap_or(ps)
                        } else {
                            vm.last_dyn_regex_tainted = prev_dyn_t;
                            ps
                        };
                        if ps == " " {
                            let base = text.as_ptr() as usize;
                            let mut str_bytes: usize = 0;
                            if text.is_empty() {
                                SplitOut::Spans(Vec::new())
                            } else if limit > 0 {
                                let trimmed = text.trim_start();
                                let mut res = Vec::new();
                                let mut rem = trimmed;
                                while res.len() + 1 < limit as usize {
                                    vm.charge_mctx_steps(1)?;
                                    if let Some(ws) = rem.find(char::is_whitespace) {
                                        if ws > 6 {
                                            str_bytes = str_bytes.saturating_add(ws);
                                        }
                                        if res.len() >= split_max_parts {
                                            return Err("Out of memory during array extend\n".to_owned());
                                        }
                                        if str_bytes > split_max_str_bytes {
                                            return Err("Out of memory: heap byte limit exceeded\n".to_owned());
                                        }
                                        let off = (rem.as_ptr() as usize) - base;
                                        res.push(Some((off, off + ws)));
                                        rem = rem[ws..].trim_start();
                                    } else {
                                        break;
                                    }
                                }
                                if !rem.is_empty() {
                                    let off = (rem.as_ptr() as usize) - base;
                                    res.push(Some((off, off + rem.len())));
                                } else if res.len() < limit as usize && !trimmed.is_empty() && text.chars().last().is_some_and(char::is_whitespace) {
                                    res.push(Some((text.len(), text.len())));
                                }
                                SplitOut::Spans(res)
                            } else if limit < 0 {
                                let trimmed = text.trim_start();
                                let mut res = Vec::new();
                                for s in trimmed.split_whitespace() {
                                    vm.charge_mctx_steps(1)?;
                                    if s.len() > 6 {
                                        str_bytes = str_bytes.saturating_add(s.len());
                                    }
                                    if res.len() >= split_max_parts {
                                        return Err("Out of memory during array extend\n".to_owned());
                                    }
                                    if str_bytes > split_max_str_bytes {
                                        return Err("Out of memory: heap byte limit exceeded\n".to_owned());
                                    }
                                    let off = (s.as_ptr() as usize) - base;
                                    res.push(Some((off, off + s.len())));
                                }
                                if !trimmed.is_empty() && text.chars().last().is_some_and(char::is_whitespace) {
                                    res.push(Some((text.len(), text.len())));
                                }
                                SplitOut::Spans(res)
                            } else {
                                let mut res = Vec::new();
                                for s in text.split_whitespace() {
                                    vm.charge_mctx_steps(1)?;
                                    if s.len() > 6 {
                                        str_bytes = str_bytes.saturating_add(s.len());
                                    }
                                    if res.len() >= split_max_parts {
                                        return Err("Out of memory during array extend\n".to_owned());
                                    }
                                    if str_bytes > split_max_str_bytes {
                                        return Err("Out of memory: heap byte limit exceeded\n".to_owned());
                                    }
                                    let off = (s.as_ptr() as usize) - base;
                                    res.push(Some((off, off + s.len())));
                                }
                                SplitOut::Spans(res)
                            }
                        } else {
                            let mut fl = crate::regex_engine::RegexFlags::default();
                            if ps == "^" {
                                fl.multiline = true;
                            }
                            let qr_interp = vm.lookup_qr_interp_full(pv, &ps);
                            let allow_re_eval = vm.current_frame_re_eval_hint()
                                || vm.is_re_eval_trusted(None, Some(pv));
                            let pat_tainted = vm.taint_mode > 0 && ps_tainted;
                            if let Some((untrusted, compile_pat)) = qr_interp {
                                if untrusted {
                                    if let Err(msg) = vm.check_dyn_re_eval_allowed_with_flags(
                                        &ps,
                                        fl,
                                        pat_tainted,
                                        allow_re_eval,
                                    ) {
                                        return Err(vm.err_at(&msg));
                                    }
                                }
                                let allow = !untrusted || allow_re_eval;
                                vm.charge_regex_compile_steps(&compile_pat)?;
                                let rx = std::rc::Rc::new(
                                    crate::regex_engine::CompiledRegex::compile_with_eval_opts(
                                        &compile_pat,
                                        fl,
                                        allow,
                                        true,
                                    )?,
                                );
                                SplitOut::Owned(vm.exec_split_with_eval_cold(None, Some(pv), &rx, &text, limit)?)
                            } else {
                                let has_raw_eval = match vm.check_dyn_re_eval_allowed_with_flags(
                                    &ps,
                                    fl,
                                    pat_tainted,
                                    allow_re_eval,
                                ) {
                                    Ok(b) => b,
                                    Err(msg) => return Err(vm.err_at(&msg)),
                                };
                                if has_raw_eval {
                                    vm.charge_regex_compile_steps(&ps)?;
                                    let rx = std::rc::Rc::new(
                                        crate::regex_engine::CompiledRegex::compile_with_eval_opts(
                                            &ps,
                                            fl,
                                            true,
                                            false,
                                        )?,
                                    );
                                    SplitOut::Owned(vm.exec_split_with_eval_cold(None, Some(pv), &rx, &text, limit)?)
                                } else {
                                    let rx = vm.get_or_compile_regex_cached(&ps, fl)?;
                                    let mut mctx = vm.make_match_context();
                                    let out = split_regex_spans(
                                        vm,
                                        &rx,
                                        &text,
                                        limit,
                                        &mut mctx,
                                        split_max_parts,
                                        split_max_str_bytes,
                                    )?;
                                    if let Some(err) = mctx.oom_error.take() {
                                        return Err(err);
                                    }
                                    if mctx.fallback_bytes_added != 0 {
                                        vm.sync_lazy_regex_budget()?;
                                    }
                                    vm.charge_mctx_steps(mctx.budget.steps_used)?;
                                    SplitOut::Spans(out)
                                }
                            }
                        }
                    }
                }
            };

            vm.list_buf.clear();
            let count = match split_out {
                SplitOut::Spans(spans) => {
                    let c = spans.len() as i64;
                    vm.check_arr_and_heap_budget(
                        spans.len(),
                        spans.len().saturating_mul(std::mem::size_of::<Value>()),
                    )?;
                    vm.list_buf
                        .try_reserve(spans.len())
                        .map_err(|_| "Out of memory during array extend\n".to_owned())?;
                    for sp in spans {
                        let sv = match sp {
                            Some((s, e)) => {
                                let sl = &text[s..e];
                                if sl.len() > 6 {
                                    vm.check_heap_budget_add(sl.len())?;
                                }
                                vm.heap.alloc_str_val(sl)
                            }
                            None => Value::UNDEF,
                        };
                        vm.list_buf.push(sv);
                    }
                    c
                }
                SplitOut::Owned(parts) => {
                    let c = parts.len() as i64;
                    vm.check_arr_and_heap_budget(
                        parts.len(),
                        parts.len().saturating_mul(std::mem::size_of::<Value>()),
                    )?;
                    vm.list_buf
                        .try_reserve(parts.len())
                        .map_err(|_| "Out of memory during array extend\n".to_owned())?;
                    for p in parts {
                        let sv = match p {
                            Some(s) => {
                                if s.len() > 6 {
                                    vm.check_heap_budget_add(s.len())?;
                                }
                                vm.heap.alloc_str_val(&s)
                            }
                            None => Value::UNDEF,
                        };
                        vm.list_buf.push(sv);
                    }
                    c
                }
            };
            if split_tainted {
                taint_list_buf(vm);
            }
            Ok(Value::from_i48_unchecked(count))
            })();
            if str_owned {
                vm.heap.release(str_val);
            }
            split_res
        }
        BuiltinId::Quotemeta => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let qres = (|| -> VmResult<Value> {
                let is_utf8 = crate::stdlib::is_utf8_flagged(vm, v);
                let use_unicode = is_utf8 || vm.cur_unicode_strings();
                let in_locale = vm.cur_use_locale();
                let s_cow = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                    std::borrow::Cow::Owned(vm.overload_to_perl_string(v)?)
                } else {
                    v.to_perl_string(&vm.heap, &vm.interner)
                };
                let s = s_cow.as_ref();
                let max_str_bytes = vm.budget.max_str_bytes;
                vm.check_str_budget(s.len())?;
                let mut out = String::new();
                out.try_reserve(s.len())
                    .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                for c in s.chars() {
                    let is_word = if in_locale {
                        if c.is_ascii() {
                            c.is_ascii_alphanumeric() || c == '_'
                        } else if (c as u32) <= 0xFF {
                            false
                        } else {
                            c.is_alphanumeric() || c == '_'
                        }
                    } else if use_unicode {
                        c.is_alphanumeric() || c == '_'
                    } else {
                        c.is_ascii_alphanumeric() || c == '_'
                    };
                    let add = c.len_utf8() + usize::from(!is_word);
                    let next_len = out
                        .len()
                        .checked_add(add)
                        .ok_or_else(|| "Out of memory during string extend\n".to_owned())?;
                    if next_len > max_str_bytes {
                        return Err("Out of memory during string extend\n".to_owned());
                    }
                    if out.capacity() - out.len() < add {
                        out.try_reserve(add)
                            .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                    }
                    if !is_word {
                        out.push('\\');
                    }
                    out.push(c);
                }
                let r = vm.heap.alloc_str(out);
                if is_utf8 {
                    crate::stdlib::mark_utf8_str_val(vm, r);
                }
                Ok(maybe_taint_result(vm, r, &[v]))
            })();
            if owned {
                vm.heap.release(v);
            }
            qres
        }
        BuiltinId::Pack => {
            if args.is_empty() {
                return Ok(vm.heap.alloc_str(String::new()));
            }
            if vm.taint_mode == 0 {
            if let Some((tb, tl)) = args[0].as_small_str() {
                if tl > 0 && tb[..tl].iter().all(|&c| matches!(c, b'C' | b'n' | b'N' | b'a')) {
                    let mut raw = [0u8; 32];
                    let mut rlen = 0usize;
                    let mut ok = true;
                    for (idx, &code) in tb[..tl].iter().enumerate() {
                        let av = args.get(idx + 1).copied().unwrap_or(Value::UNDEF);
                        match code {
                            b'C' => {
                                let v = if let Some(i) = av.as_inline_int() {
                                    i as u8
                                } else {
                                    ok = false;
                                    break;
                                };
                                if rlen + 1 > raw.len() { ok = false; break; }
                                raw[rlen] = v;
                                rlen += 1;
                            }
                            b'n' => {
                                let v = if let Some(i) = av.as_inline_int() {
                                    i as u16
                                } else {
                                    ok = false;
                                    break;
                                };
                                if rlen + 2 > raw.len() { ok = false; break; }
                                raw[rlen] = (v >> 8) as u8;
                                raw[rlen + 1] = v as u8;
                                rlen += 2;
                            }
                            b'N' => {
                                let v = if let Some(i) = av.as_inline_int() {
                                    i as u32
                                } else {
                                    ok = false;
                                    break;
                                };
                                if rlen + 4 > raw.len() { ok = false; break; }
                                raw[rlen..rlen + 4].copy_from_slice(&v.to_be_bytes());
                                rlen += 4;
                            }
                            b'a' => {
                                if rlen + 1 > raw.len() { ok = false; break; }
                                let b = if let Some((sb, sl)) = av.as_small_str() {
                                    if sl == 0 {
                                        0u8
                                    } else if sb[0] < 0x80 {
                                        sb[0]
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                } else {
                                    ok = false;
                                    break;
                                };
                                raw[rlen] = b;
                                rlen += 1;
                            }
                            _ => { ok = false; break; }
                        }
                    }
                    if ok {
                        let mut utf8 = [0u8; 64];
                        let mut ulen = 0usize;
                        for &b in &raw[..rlen] {
                            if b < 0x80 {
                                utf8[ulen] = b;
                                ulen += 1;
                            } else {
                                utf8[ulen] = 0xC0 | (b >> 6);
                                utf8[ulen + 1] = 0x80 | (b & 0x3F);
                                ulen += 2;
                            }
                        }
                        let s = unsafe { std::str::from_utf8_unchecked(&utf8[..ulen]) };
                        return Ok(vm.heap.alloc_str_val(s));
                    }
                }
            }
            }
            let tmpl = if !vm.overloads.is_empty() && vm.is_overloaded(args[0]) {
                vm.overload_to_perl_string(args[0])?
            } else {
                args[0].to_perl_string(&vm.heap, &vm.interner).into_owned()
            };
            let (s, is_utf8) = perl_pack_str(vm, &tmpl, &args[1..])?;
            let res = if is_utf8 {
                let sid = vm.heap.alloc(HeapObj::Str(s));
                let val = Value::from_heap(sid);
                crate::stdlib::mark_utf8_str_val(vm, val);
                val
            } else {
                vm.heap.alloc_str(s)
            };
            Ok(maybe_taint_result(vm, res, &args))
        }
        BuiltinId::Unpack => {
            if args.is_empty() {
                return Ok(Value::UNDEF);
            }
            let (data_val, data_owned) = if args.len() >= 2 {
                (args[1], false)
            } else {
                read_underscore_maybe_tied(vm)?
            };
            let unpack_res = (|| -> VmResult<Value> {
            if vm.taint_mode == 0 {
            if let Some((tb, tl)) = args[0].as_small_str() {
                if tl > 0
                    && tb[..tl].iter().all(|&c| matches!(c, b'C' | b'n' | b'N'))
                    && !crate::stdlib::is_utf8_flagged(vm, data_val)
                {
                    let mut raw = [0u8; 32];
                    let mut rlen = 0usize;
                    let mut ok = true;
                    let mut extract = |s: &str| {
                        for ch in s.chars() {
                            let cp = ch as u32;
                            if cp > 0xFF || rlen >= raw.len() {
                                ok = false;
                                break;
                            }
                            raw[rlen] = cp as u8;
                            rlen += 1;
                        }
                    };
                    if let Some((sb, sl)) = data_val.as_small_str() {
                        let s = unsafe { std::str::from_utf8_unchecked(&sb[..sl]) };
                        extract(s);
                    } else if let Some(sid) = data_val.as_heap() {
                        if let Some(HeapObj::Str(s)) = vm.heap.get(sid) {
                            extract(s.as_str());
                        } else {
                            ok = false;
                        }
                    } else {
                        ok = false;
                    }
                    if ok {
                        let mut need = 0usize;
                        for &c in &tb[..tl] {
                            need += match c { b'C' => 1, b'n' => 2, _ => 4 };
                        }
                        if rlen >= need {
                            let mut pos = 0usize;
                            if ctx == Context::List {
                                vm.list_buf.clear();
                                for &c in &tb[..tl] {
                                    let val = match c {
                                        b'C' => { let v = raw[pos] as i64; pos += 1; v }
                                        b'n' => { let v = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as i64; pos += 2; v }
                                        _ => { let v = u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]) as i64; pos += 4; v }
                                    };
                                    vm.list_buf.push(Value::from_i48_unchecked(val));
                                }
                                return Ok(Value::from_i48_unchecked(tl as i64));
                            } else {
                                let val = match tb[0] {
                                    b'C' => raw[0] as i64,
                                    b'n' => u16::from_be_bytes([raw[0], raw[1]]) as i64,
                                    _ => u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as i64,
                                };
                                return Ok(Value::from_i48_unchecked(val));
                            }
                        }
                    }
                }
            }
            }
            let (tmpl, tmpl_t) = arg_to_pathname_tainted(vm, args[0])?;
            let (data, data_t) = arg_to_pathname_tainted(vm, data_val)?;
            let data_is_utf8 = crate::stdlib::is_utf8_flagged(vm, data_val);
            let mut vals = perl_unpack_str(vm, &tmpl, &data, data_is_utf8)?;
            if vm.taint_mode != 0
                && (tmpl_t
                    || data_t
                    || args.iter().any(|&a| vm.is_value_tainted(a))
                    || vm.is_value_tainted(data_val))
            {
                for v in &mut vals {
                    if v.is_defined(&vm.heap) && !vm.is_value_tainted(*v) {
                        let tv = vm.taint_value(*v);
                        if v.is_heap() {
                            vm.heap.release(*v);
                        }
                        *v = tv;
                    }
                }
            }
            if ctx == Context::List {
                let n = vals.len() as i64;
                vm.list_buf.clear();
                vm.list_buf.extend(vals);
                Ok(Value::from_i48_unchecked(n))
            } else if let Some(first) = vals.into_iter().next() {
                Ok(first)
            } else {
                Ok(Value::UNDEF)
            }
            })();
            if data_owned {
                vm.heap.release(data_val);
            }
            unpack_res
        }
        BuiltinId::Push => {
            if args.is_empty() {
                return Ok(Value::ZERO);
            }
            let Some(arr_id) = vm.resolve_array_id(args[0]) else {
                return Ok(Value::ZERO);
            };
            if args.len() > 1 && (vm.is_readonly(arr_id) || vm.is_readonly_match_array(arr_id)) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            if !vm.tied_arrays.is_empty() {
                if let Some(tie_obj) = vm.tied_arrays.get_live(arr_id, &vm.heap) {
                    if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::PUSH_METHOD, &args[1..], Context::Scalar) {
                        return res;
                    }
                    return Ok(Value::ZERO);
                }
            }
            let added = args.len().saturating_sub(1);
            let (cur_len, old_cap) = match vm.heap.get(arr_id) {
                Some(HeapObj::Array(arr)) => (arr.len(), arr.capacity()),
                _ => (0, 0),
            };
            let new_len = cur_len.saturating_add(added);
            let extra_bytes = new_len
                .saturating_sub(old_cap)
                .saturating_mul(std::mem::size_of::<Value>());
            vm.check_arr_and_heap_budget(new_len, extra_bytes)?;
            let mut new_cap = old_cap;
            let len = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(arr_id) {
                arr.try_reserve(added)
                    .map_err(|_| "Out of memory during array extend\n".to_owned())?;
                for &v in &args[1..] {
                    arr.push(v);
                }
                new_cap = arr.capacity();
                arr.len()
            } else {
                0
            };
            for &v in &args[1..] {
                vm.heap.retain(v);
            }
            if new_cap != old_cap {
                vm.heap.record_container_delta(
                    old_cap.saturating_mul(std::mem::size_of::<Value>()),
                    new_cap.saturating_mul(std::mem::size_of::<Value>()),
                );
            }
            Ok(Value::from_i48_unchecked(len as i64))
        }
        BuiltinId::Pop => {
            let arr_id = if let Some(&a) = args.first() {
                vm.resolve_array_id(a)
            } else if vm.is_top_level_frame() {
                Some(vm.get_global_array(SymId::MAIN, SymId::ARGV))
            } else {
                Some(vm.current_args_array())
            };
            let Some(id) = arr_id else {
                return Ok(Value::UNDEF);
            };
            if vm.is_readonly(id) || vm.is_readonly_match_array(id) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            if !vm.tied_arrays.is_empty() {
                if let Some(tie_obj) = vm.tied_arrays.get_live(id, &vm.heap) {
                    if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::POP_METHOD, &[], Context::Scalar) {
                        return res;
                    }
                    return Ok(Value::UNDEF);
                }
            }
            let (popped, new_len) = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(id) {
                let p = arr.pop();
                (p, arr.len())
            } else {
                (None, 0)
            };
            if let Some(pv) = popped {
                if !vm.elem_ref_cells.is_empty() {
                    vm.splice_array_elem_refs(id, new_len, &[pv], 0);
                }
                if !vm.readonly_array_elems.is_empty() {
                    vm.remove_readonly_array_elem(id, vm.heap.gen_of(id), new_len);
                }
            }
            let popped = match popped {
                Some(v) => Some(vm.deref_lvalue_consume(v)?),
                None => None,
            };
            Ok(popped.unwrap_or(Value::UNDEF))
        }
        BuiltinId::Unshift => {
            if args.is_empty() {
                return Ok(Value::ZERO);
            }
            let Some(arr_id) = vm.resolve_array_id(args[0]) else {
                return Ok(Value::ZERO);
            };
            if vm.is_readonly(arr_id) || vm.is_readonly_match_array(arr_id) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            if !vm.tied_arrays.is_empty() {
                if let Some(tie_obj) = vm.tied_arrays.get_live(arr_id, &vm.heap) {
                    if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::UNSHIFT_METHOD, &args[1..], Context::Scalar) {
                        return res;
                    }
                    return Ok(Value::ZERO);
                }
            }
            let added = args.len().saturating_sub(1);
            let (cur_len, old_cap) = match vm.heap.get(arr_id) {
                Some(HeapObj::Array(arr)) => (arr.len(), arr.capacity()),
                _ => (0, 0),
            };
            let new_len = cur_len.saturating_add(added);
            vm.check_arr_and_heap_budget(
                new_len,
                new_len.saturating_mul(std::mem::size_of::<Value>()),
            )?;
            let mut new_vec = Vec::new();
            new_vec
                .try_reserve(new_len)
                .map_err(|_| "Out of memory during array extend\n".to_owned())?;
            for &v in &args[1..] {
                vm.heap.retain(v);
            }
            let mut new_cap = old_cap;
            let len = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(arr_id) {
                new_vec.extend_from_slice(&args[1..]);
                new_vec.append(arr);
                *arr = new_vec;
                new_cap = arr.capacity();
                arr.len()
            } else {
                0
            };
            if added > 0 {
                if !vm.elem_ref_cells.is_empty() {
                    vm.splice_array_elem_refs(arr_id, 0, &[], added);
                }
                if !vm.readonly_array_elems.is_empty() {
                    vm.shift_readonly_array_elems_right(arr_id, 0, added);
                }
            }
            if new_cap != old_cap {
                vm.heap.record_container_delta(
                    old_cap.saturating_mul(std::mem::size_of::<Value>()),
                    new_cap.saturating_mul(std::mem::size_of::<Value>()),
                );
            }
            Ok(Value::from_i48_unchecked(len as i64))
        }
        BuiltinId::Splice => {
            if args.is_empty() {
                return Ok(Value::UNDEF);
            }
            let Some(arr_id) = vm.resolve_array_id(args[0]) else {
                return Ok(Value::UNDEF);
            };
            if vm.is_readonly(arr_id) || vm.is_readonly_match_array(arr_id) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            if let Some(tie_obj) = vm.tied_arrays.get_live(arr_id, &vm.heap) {
                if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::SPLICE_METHOD, &args[1..], ctx) {
                    return res;
                }
                let eff_obj = tie_obj.deref_cell(&vm.heap);
                let pkg = eff_obj
                    .as_blessable_or_target(&vm.heap)
                    .and_then(|tid| vm.heap.blessed(tid))
                    .unwrap_or(SymId::MAIN);
                return Err(vm.err_at(&format!(
                    "Can't locate object method \"SPLICE\" via package \"{}\"",
                    vm.interner.resolve(pkg)
                )));
            }
            vm.bump_if_isa_array(arr_id);
            let arr_len = match vm.heap.get(arr_id) {
                Some(HeapObj::Array(arr)) => arr.len(),
                _ => 0,
            };
            let len = arr_len as i64;
            let off = args
                .get(1)
                .map(|v| {
                    let o = v.to_i64(&vm.heap);
                    if o < 0 { (len + o).max(0) as usize } else { (o as usize).min(arr_len) }
                })
                .unwrap_or(0);
            let count = args
                .get(2)
                .map(|v| {
                    let c = v.to_i64(&vm.heap);
                    if c < 0 {
                        ((len + c) - off as i64).max(0) as usize
                    } else {
                        (c as usize).min(arr_len.saturating_sub(off))
                    }
                })
                .unwrap_or(arr_len.saturating_sub(off));
            let repl: Vec<Value> = if args.len() > 3 {
                args[3..].to_vec()
            } else {
                Vec::new()
            };
            let old_cap = match vm.heap.get(arr_id) {
                Some(HeapObj::Array(arr)) => arr.capacity(),
                _ => 0,
            };
            let new_len = arr_len.saturating_sub(count).saturating_add(repl.len());
            let extra_bytes = new_len
                .saturating_sub(old_cap)
                .saturating_mul(std::mem::size_of::<Value>());
            vm.check_arr_and_heap_budget(new_len, extra_bytes)?;
            for &r in &repl {
                vm.heap.retain(r);
            }
            let mut new_cap = old_cap;
            let repl_len = repl.len();
            let removed = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(arr_id) {
                let rem = arr.splice(off..off + count, repl).collect::<Vec<_>>();
                new_cap = arr.capacity();
                rem
            } else {
                Vec::new()
            };
            if !vm.elem_ref_cells.is_empty() {
                vm.splice_array_elem_refs(arr_id, off, &removed, repl_len);
            }
            if !vm.readonly_array_elems.is_empty() {
                vm.splice_readonly_array_elems(arr_id, off, count, repl_len);
            }
            if new_cap != old_cap {
                vm.heap.record_container_delta(
                    old_cap.saturating_mul(std::mem::size_of::<Value>()),
                    new_cap.saturating_mul(std::mem::size_of::<Value>()),
                );
            }
            if ctx == Context::List {
                let n = removed.len() as i64;
                vm.list_buf.clear();
                vm.list_buf.extend(removed);
                Ok(Value::from_i48_unchecked(n))
            } else {
                let last = removed.last().copied().unwrap_or(Value::UNDEF);
                for v in &removed[..removed.len().saturating_sub(1)] {
                    vm.heap.release(*v);
                }
                Ok(last)
            }
        }
        BuiltinId::Scalar => {
            if let Some(&v) = args.first() {
                if let Some(id) = v.as_ref_target(&vm.heap).or_else(|| v.as_heap()) {
                    if let Some(tie_obj) = vm.tied_hashes.get_live(id, &vm.heap) {
                        return tied_hash_scalar_or_firstkey(vm, id, tie_obj);
                    }
                    if vm.is_named_capture_hash(id) && vm.named_hashes_dirty {
                        let n = vm.named_capture_keys(vm.is_all_named_capture_hash(id)).len() as i64;
                        return Ok(Value::from_i48_unchecked(n));
                    }
                    if id == vm.capture_arr_id && vm.caret_capture_dirty {
                        return Ok(Value::from_i48_unchecked(vm.caret_capture_len() as i64));
                    }
                    if let Some(tie_obj) = vm.tied_arrays.get_live(id, &vm.heap) {
                        if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                            return res;
                        }
                        return Ok(Value::ZERO);
                    }
                    match vm.heap.get(id) {
                        Some(HeapObj::Array(a)) => Ok(Value::from_i48_unchecked(a.len() as i64)),
                        Some(HeapObj::Hash(h)) => Ok(Value::from_i48_unchecked(h.len() as i64)),
                        _ => {
                            vm.heap.retain(v);
                            Ok(v)
                        }
                    }
                } else {
                    Ok(v)
                }
            } else {
                Ok(Value::UNDEF)
            }
        }
        BuiltinId::Keys => {
            let Some(&h) = args.first() else {
                return Ok(Value::ZERO);
            };
            let Some(id) = h.as_ref_target(&vm.heap).or_else(|| h.as_heap()) else {
                return Ok(Value::ZERO);
            };
            if !vm.each_iters.is_empty() {
                vm.each_iters.remove(&id.0);
                vm.ext_state_mut::<HashMap<u32, HashSet<String>>>(EXT_EACH_HASH_KEYS)
                    .remove(&id.0);
                vm.ext_state_mut::<HashMap<u32, String>>(EXT_TIED_EACH_LAST_KEY)
                    .remove(&id.0);
            }
            if let Some(pkg) = vm.stash_hash_pkg(id) {
                vm.sync_stash_hash(pkg, id);
            }
            vm.refresh_errno_hash_if_needed(id)?;
            if vm.is_named_capture_hash(id) && vm.named_hashes_dirty {
                let keys = vm.named_capture_keys(vm.is_all_named_capture_hash(id));
                let count = keys.len() as i64;
                if ctx == Context::List {
                    vm.list_buf.clear();
                    for k in keys {
                        vm.list_buf.push(vm.heap.alloc_str(k));
                    }
                }
                return Ok(Value::from_i48_unchecked(count));
            }
            if id == vm.capture_arr_id && vm.caret_capture_dirty {
                let len = vm.caret_capture_len();
                if ctx == Context::List {
                    vm.list_buf.clear();
                    for i in 0..len {
                        vm.list_buf.push(Value::from_i48_unchecked(i as i64));
                    }
                }
                return Ok(Value::from_i48_unchecked(len as i64));
            }
            if let Some(tie_obj) = vm.tied_hashes.get_live(id, &vm.heap) {
                if ctx != Context::List && is_builtin_bool_context(vm, false) {
                    return tied_hash_scalar_or_firstkey(vm, id, tie_obj);
                }
                let mut key_vals = Vec::new();
                if let Some(first_res) = call_tied_method_opt(vm, tie_obj, SymId::FIRSTKEY, &[], Context::Scalar) {
                    let mut cur = first_res?;
                    while cur.is_defined(&vm.heap) {
                        key_vals.push(cur);
                        match call_tied_method_opt(vm, tie_obj, SymId::NEXTKEY, &[cur], Context::Scalar) {
                            Some(nr) => cur = nr?,
                            None => break,
                        }
                    }
                }
                let count = key_vals.len() as i64;
                if ctx == Context::List {
                    vm.list_buf.clear();
                    vm.list_buf.extend(key_vals);
                } else {
                    for kv in key_vals {
                        vm.heap.release(kv);
                    }
                }
                return Ok(Value::from_i48_unchecked(count));
            }
            if let Some(tie_obj) = vm.tied_arrays.get_live(id, &vm.heap) {
                let sz = match call_tied_method_opt(vm, tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                    Some(r) => {
                        let rv = r?;
                        let n = rv.to_i64(&vm.heap).max(0) as usize;
                        vm.heap.release(rv);
                        n
                    }
                    None => 0,
                };
                if ctx == Context::List {
                    vm.list_buf.clear();
                    for idx in 0..sz {
                        vm.list_buf.push(Value::from_i48_unchecked(idx as i64));
                    }
                }
                return Ok(Value::from_i48_unchecked(sz as i64));
            }
            if ctx != Context::List {
                let count = match vm.heap.get(id) {
                    Some(HeapObj::Hash(map)) => map.len() as i64,
                    Some(HeapObj::Array(arr)) => arr.len() as i64,
                    _ => 0,
                };
                return Ok(Value::from_i48_unchecked(count));
            }
            let keys: Vec<String> = match vm.heap.get(id) {
                Some(HeapObj::Hash(map)) => map.keys_vec(),
                Some(HeapObj::Array(arr)) => (0..arr.len()).map(|i| i.to_string()).collect(),
                _ => Vec::new(),
            };
            let count = keys.len() as i64;
            if ctx == Context::List {
                vm.list_buf.clear();
                for k in keys {
                    let sv = vm.alloc_hash_key_str(id, k);
                    vm.list_buf.push(sv);
                }
            }
            Ok(Value::from_i48_unchecked(count))
        }
        BuiltinId::Values => {
            let Some(&h) = args.first() else {
                return Ok(Value::ZERO);
            };
            let Some(id) = h.as_ref_target(&vm.heap).or_else(|| h.as_heap()) else {
                return Ok(Value::ZERO);
            };
            if !vm.each_iters.is_empty() {
                vm.each_iters.remove(&id.0);
                vm.ext_state_mut::<HashMap<u32, HashSet<String>>>(EXT_EACH_HASH_KEYS)
                    .remove(&id.0);
                vm.ext_state_mut::<HashMap<u32, String>>(EXT_TIED_EACH_LAST_KEY)
                    .remove(&id.0);
            }
            if let Some(pkg) = vm.stash_hash_pkg(id) {
                vm.sync_stash_hash(pkg, id);
            }
            vm.refresh_errno_hash_if_needed(id)?;
            if vm.is_named_capture_hash(id) && vm.named_hashes_dirty {
                if ctx != Context::List {
                    let n = vm.named_capture_keys(vm.is_all_named_capture_hash(id)).len() as i64;
                    return Ok(Value::from_i48_unchecked(n));
                }
                vm.flush_named_capture_hashes()?;
            }
            if id == vm.capture_arr_id && vm.caret_capture_dirty {
                if ctx != Context::List {
                    return Ok(Value::from_i48_unchecked(vm.caret_capture_len() as i64));
                }
                vm.sync_caret_capture_array_checked()?;
            }
            if let Some(tie_obj) = vm.tied_hashes.get_live(id, &vm.heap) {
                if ctx != Context::List && is_builtin_bool_context(vm, false) {
                    return tied_hash_scalar_or_firstkey(vm, id, tie_obj);
                }
                let mut val_list = Vec::new();
                if let Some(first_res) = call_tied_method_opt(vm, tie_obj, SymId::FIRSTKEY, &[], Context::Scalar) {
                    let mut cur = first_res?;
                    while cur.is_defined(&vm.heap) {
                        let fv = match call_tied_method_opt(vm, tie_obj, SymId::FETCH, &[cur], Context::Scalar) {
                            Some(fr) => fr?,
                            None => Value::UNDEF,
                        };
                        val_list.push(fv);
                        let prev = cur;
                        cur = match call_tied_method_opt(vm, tie_obj, SymId::NEXTKEY, &[prev], Context::Scalar) {
                            Some(nr) => nr?,
                            None => {
                                vm.heap.release(prev);
                                break;
                            }
                        };
                        vm.heap.release(prev);
                    }
                }
                let count = val_list.len() as i64;
                if ctx == Context::List {
                    vm.list_buf.clear();
                    vm.list_buf.extend(val_list);
                } else {
                    for vv in val_list {
                        vm.heap.release(vv);
                    }
                }
                return Ok(Value::from_i48_unchecked(count));
            }
            if let Some(tie_obj) = vm.tied_arrays.get_live(id, &vm.heap) {
                let sz = match call_tied_method_opt(vm, tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
                    Some(r) => {
                        let rv = r?;
                        let n = rv.to_i64(&vm.heap).max(0) as usize;
                        vm.heap.release(rv);
                        n
                    }
                    None => 0,
                };
                if ctx == Context::List {
                    vm.list_buf.clear();
                    for idx in 0..sz {
                        let iv = Value::from_i48_unchecked(idx as i64);
                        let fv = match call_tied_method_opt(vm, tie_obj, SymId::FETCH, &[iv], Context::Scalar) {
                            Some(fr) => fr?,
                            None => Value::UNDEF,
                        };
                        vm.list_buf.push(fv);
                    }
                }
                return Ok(Value::from_i48_unchecked(sz as i64));
            }
            if ctx != Context::List {
                let count = match vm.heap.get(id) {
                    Some(HeapObj::Hash(map)) => map.len() as i64,
                    Some(HeapObj::Array(arr)) => arr.len() as i64,
                    _ => 0,
                };
                return Ok(Value::from_i48_unchecked(count));
            }
            let vals: Vec<Value> = match vm.heap.get(id) {
                Some(HeapObj::Hash(map)) => map.values_vec(),
                Some(HeapObj::Array(arr)) => arr.clone(),
                _ => Vec::new(),
            };
            let count = vals.len() as i64;
            if ctx == Context::List {
                vm.list_buf.clear();
                for v in vals {
                    vm.heap.retain(v);
                    vm.list_buf.push(v);
                }
            }
            Ok(Value::from_i48_unchecked(count))
        }
        BuiltinId::Each => {
            // Simple stateful iterator backed by vm.each_iters (supports both %hash and @array + tied)
            let Some(&h) = args.first() else {
                return Ok(Value::UNDEF);
            };
            let Some(id) = h.as_ref_target(&vm.heap).or_else(|| h.as_heap()) else {
                return Ok(Value::UNDEF);
            };
            vm.refresh_errno_hash_if_needed(id)?;
            if vm.is_named_capture_hash(id) && vm.named_hashes_dirty {
                vm.flush_named_capture_hashes()?;
            }
            if id == vm.capture_arr_id && vm.caret_capture_dirty {
                vm.sync_caret_capture_array_checked()?;
            }
            if let Some(tie_obj) = vm.tied_hashes.get_live(id, &vm.heap) {
                return builtin_each_tied_hash(vm, id, tie_obj, ctx);
            }
            if let Some(tie_obj) = vm.tied_arrays.get_live(id, &vm.heap) {
                return builtin_each_tied_array(vm, id, tie_obj, ctx);
            }
            if matches!(vm.heap.get(id), Some(HeapObj::Array(_))) {
                let cur_gen = vm.heap.gen_of(id);
                let gen_ok = vm
                    .rare_state
                    .as_deref()
                    .and_then(|r| r.each_iter_gens.get(&id.0).copied())
                    == Some(cur_gen);
                let idx = if gen_ok {
                    vm.each_iters.get(&id.0).copied().unwrap_or(0)
                } else {
                    vm.each_iters.remove(&id.0);
                    0
                };
                let item = match vm.heap.get(id) {
                    Some(HeapObj::Array(arr)) => arr.get(idx).copied(),
                    _ => None,
                };
                let Some(raw_v) = item else {
                    vm.each_iters.remove(&id.0);
                    vm.list_buf.clear();
                    return Ok(Value::UNDEF);
                };
                let v = read_lvalue_slot(vm, raw_v);
                vm.each_iters.insert(id.0, idx + 1);
                vm.rare_mut().each_iter_gens.insert(id.0, cur_gen);
                let iv = Value::from_i48_unchecked(idx as i64);
                if ctx == Context::List {
                    vm.list_buf.clear();
                    vm.list_buf.push(iv);
                    vm.heap.retain(v);
                    vm.list_buf.push(v);
                    return Ok(Value::from_i48_unchecked(2));
                }
                return Ok(iv);
            }
            let pairs: Vec<(String, Value)> = match vm.heap.get(id) {
                Some(HeapObj::Hash(map)) => map.entries_vec(),
                _ => Vec::new(),
            };
            let cur_gen = vm.heap.gen_of(id);
            let gen_ok = vm
                .rare_state
                .as_deref()
                .and_then(|r| r.each_iter_gens.get(&id.0).copied())
                == Some(cur_gen);
            let idx = if gen_ok {
                vm.each_iters.get(&id.0).copied().unwrap_or(0)
            } else {
                vm.each_iters.remove(&id.0);
                0
            };
            if idx == 0 {
                let init_keys: HashSet<String> = pairs.iter().map(|(k, _)| k.clone()).collect();
                vm.ext_state_mut::<HashMap<u32, HashSet<String>>>(EXT_EACH_HASH_KEYS)
                    .insert(id.0, init_keys);
            } else {
                let inserted = {
                    let map = vm.ext_state_mut::<HashMap<u32, HashSet<String>>>(EXT_EACH_HASH_KEYS);
                    if let Some(seen) = map.get_mut(&id.0) {
                        let mut any_new = false;
                        for (k, _) in &pairs {
                            if !seen.contains(k) {
                                any_new = true;
                                seen.insert(k.clone());
                            }
                        }
                        any_new
                    } else {
                        false
                    }
                };
                if inserted {
                    warn_each_after_insert(vm);
                }
            }
            if idx >= pairs.len() {
                vm.each_iters.remove(&id.0);
                vm.ext_state_mut::<HashMap<u32, HashSet<String>>>(EXT_EACH_HASH_KEYS)
                    .remove(&id.0);
                vm.list_buf.clear();
                return Ok(Value::UNDEF);
            }
            let (k, raw_v) = pairs[idx].clone();
            let v = read_lvalue_slot(vm, raw_v);
            vm.each_iters.insert(id.0, idx + 1);
            vm.rare_mut().each_iter_gens.insert(id.0, cur_gen);
            let kv = vm.alloc_hash_key_str(id, k);
            if ctx == Context::List {
                vm.list_buf.clear();
                vm.list_buf.push(kv);
                vm.heap.retain(v);
                vm.list_buf.push(v);
                Ok(Value::from_i48_unchecked(2))
            } else {
                Ok(kv)
            }
        }
        BuiltinId::Exists | BuiltinId::Delete => Ok(Value::UNDEF),
        BuiltinId::Abs => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let out = eval_unary_math_builtin(vm, v, "abs", |vm, n| Ok(vm.num_to_value(n.abs())));
            if owned {
                vm.heap.release(v);
            }
            out
        }
        BuiltinId::Int => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let out = eval_unary_math_builtin(vm, v, "int", |vm, n| Ok(trunc_f64_to_int_val(vm, n)));
            if owned {
                vm.heap.release(v);
            }
            out
        }
        BuiltinId::Sqrt => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let out = eval_unary_math_builtin(vm, v, "sqrt", |vm, n| {
                if n < 0.0 {
                    return Err(format!(
                        "Can't take sqrt of {} at {} line {}.\n",
                        n,
                        vm.current_file(),
                        vm.current_line()
                    ));
                }
                Ok(Value::from_f64(n.sqrt()))
            });
            if owned {
                vm.heap.release(v);
            }
            out
        }
        BuiltinId::Sin => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let out = eval_unary_math_builtin(vm, v, "sin", |_vm, n| Ok(Value::from_f64(n.sin())));
            if owned {
                vm.heap.release(v);
            }
            out
        }
        BuiltinId::Cos => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let out = eval_unary_math_builtin(vm, v, "cos", |_vm, n| Ok(Value::from_f64(n.cos())));
            if owned {
                vm.heap.release(v);
            }
            out
        }
        BuiltinId::Atan2 => {
            let y_val = args.first().copied().unwrap_or(Value::ZERO);
            let x_val = args.get(1).copied().unwrap_or(Value::ZERO);
            if !vm.overloads.is_empty() && (vm.is_overloaded(y_val) || vm.is_overloaded(x_val)) {
                if let Some(res) = call_atan2_overload(vm, y_val, x_val) {
                    return res;
                }
                let y = if vm.is_overloaded(y_val) {
                    vm.overload_to_f64(y_val)?
                } else {
                    y_val.to_f64(&vm.heap)
                };
                let x = if vm.is_overloaded(x_val) {
                    vm.overload_to_f64(x_val)?
                } else {
                    x_val.to_f64(&vm.heap)
                };
                return Ok(Value::from_f64(y.atan2(x)));
            }
            let y = y_val.to_f64(&vm.heap);
            let x = x_val.to_f64(&vm.heap);
            Ok(Value::from_f64(y.atan2(x)))
        }
        BuiltinId::Exp => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let out = eval_unary_math_builtin(vm, v, "exp", |_vm, n| Ok(Value::from_f64(n.exp())));
            if owned {
                vm.heap.release(v);
            }
            out
        }
        BuiltinId::Log => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let out = eval_unary_math_builtin(vm, v, "log", |vm, n| {
                if n <= 0.0 {
                    return Err(format!(
                        "Can't take log of {} at {} line {}.\n",
                        n,
                        vm.current_file(),
                        vm.current_line()
                    ));
                }
                Ok(Value::from_f64(n.ln()))
            });
            if owned {
                vm.heap.release(v);
            }
            out
        }
        BuiltinId::Rand => {
            let max = if args.len() > 1 {
                args.len() as f64
            } else if let Some(&v) = args.first() {
                if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                    vm.overload_to_f64(v)?
                } else {
                    let dv = v.deref_cell(&vm.heap);
                    if let Some(id) = dv.as_heap() {
                        match vm.heap.get(id) {
                            Some(HeapObj::Array(a)) => a.len() as f64,
                            Some(HeapObj::Hash(h)) => h.len() as f64,
                            _ => v.to_f64(&vm.heap),
                        }
                    } else {
                        v.to_f64(&vm.heap)
                    }
                }
            } else {
                1.0
            };
            let max = if max == 0.0 { 1.0 } else { max };
            Ok(Value::from_f64(vm.next_rand() * max))
        }
        BuiltinId::Srand => {
            let seed = if let Some(&arg) = args.first() {
                let is_ov = !vm.overloads.is_empty() && vm.is_overloaded(arg);
                let f = if is_ov {
                    vm.overload_to_f64(arg)?
                } else {
                    arg.to_f64(&vm.heap)
                };
                if f.is_finite() && (f >= 18446744073709551616.0 || f < -9223372036854775808.0) {
                    let msg = vm.err_at("Integer overflow in srand");
                    let _ = vm.emit_runtime_warning(msg);
                }
                if is_ov {
                    if f.is_finite() { f.trunc() as i64 as u64 } else { 0 }
                } else {
                    arg.to_i64(&vm.heap) as u64
                }
            } else {
                crate::platform::unix_time_nanos()
                    ^ ((crate::platform::process_id() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
            };
            vm.rng_seeded = true;
            vm.rng_state = ((seed & 0xFFFF_FFFF) << 16) | 0x330E;
            if seed == 0 {
                Ok(vm.heap.alloc_str("0 but true".to_owned()))
            } else {
                Ok(Value::from_i64(seed as i64, &mut vm.heap))
            }
        }
        BuiltinId::Defined => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let is_def = v.is_defined(&vm.heap);
            if owned {
                vm.heap.release(v);
            }
            if is_def {
                Ok(Value::ONE)
            } else {
                Ok(vm.heap.alloc_str(String::new()))
            }
        }
        BuiltinId::Ref => {
            let empty_sstr = Value::from_small_str("").unwrap_or(Value::UNDEF);
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let res = (|| -> VmResult<Value> {
                let Some(target) = v.as_blessable_or_target(&vm.heap) else {
                    return Ok(empty_sstr);
                };
                if let Some(pkg) = vm.heap.blessed(target) {
                    let name = vm.interner.resolve(pkg);
                    Ok(vm.heap.alloc_str_val(name))
                } else if v.deref_cell(&vm.heap).as_heap() == Some(target)
                    && matches!(vm.heap.get(target), Some(HeapObj::Io(_)))
                {
                    Ok(vm.heap.alloc_str_val("GLOB"))
                } else {
                    let inner_kind = match vm.heap.get(target) {
                        Some(HeapObj::ScalarCell(inner)) => inner
                            .as_heap()
                            .and_then(|id| vm.heap.get(id))
                            .and_then(|o| match o {
                                HeapObj::Regex(_) => Some("REGEXP"),
                                HeapObj::Glob(_) => Some("GLOB"),
                                _ => None,
                            }),
                        Some(HeapObj::LvalueElem { .. }) => ref_lvalue_elem_kind(vm, target),
                        _ => None,
                    };
                    if let Some(kind_str) = inner_kind {
                        Ok(vm.heap.alloc_str_val(kind_str))
                    } else {
                        Ok(vm.heap.alloc_str_val(vm.heap.reftype_str(target)))
                    }
                }
            })();
            if owned {
                vm.heap.release(v);
            }
            res
        }
        BuiltinId::Wantarray => {
            match vm.caller_context() {
                Context::List => Ok(Value::ONE),
                Context::Scalar => Ok(vm.heap.alloc_str(String::new())),
                Context::Void => Ok(Value::UNDEF),
            }
        }
        BuiltinId::Caller => {
            let depth = args.first().map(|v| v.to_i64(&vm.heap).max(0) as usize).unwrap_or(0);
            if let Some((pkg, file, line)) = vm.caller_info(depth) {
                let ps = vm.heap.alloc_str(pkg);
                if ctx == Context::List {
                    let fs = vm.heap.alloc_str(file);
                    vm.list_buf.clear();
                    vm.list_buf.push(ps);
                    vm.list_buf.push(fs);
                    vm.list_buf.push(Value::from_i48_unchecked(line as i64));
                    vm.list_written = true;
                    Ok(Value::from_i48_unchecked(3))
                } else {
                    Ok(ps)
                }
            } else {
                Ok(Value::UNDEF)
            }
        }
        BuiltinId::Die => {
            let msg = if args.is_empty() {
                let (prev, _) = vm.read_global_scalar_str(SymId::MAIN, SymId::EVAL_ERR)?;
                if prev.is_empty() {
                    "Died\n".to_owned()
                } else {
                    format!("{}\t...propagated\n", prev.trim_end())
                }
            } else {
                let mut m = String::new();
                for a in args {
                    m.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
                }
                if !m.ends_with('\n') {
                    let line = vm.current_line();
                    let file = vm.current_file();
                    m.push_str(&format!(" at {} line {}.\n", file, line));
                }
                m
            };
            Err(msg)
        }
        BuiltinId::Warn => {
            let mut m = String::new();
            if args.is_empty() {
                let (prev, _) = vm.read_global_scalar_str(SymId::MAIN, SymId::EVAL_ERR)?;
                if prev.is_empty() {
                    m.push_str("Warning: something's wrong");
                } else {
                    m.push_str(&prev);
                    m.push_str("\t...caught");
                }
            } else {
                for a in args {
                    m.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
                }
            }
            if !m.ends_with('\n') {
                m.push_str(&format!(" at {} line {}.\n", vm.current_file(), vm.current_line()));
            }
            if !try_warn_to_redirected_stderr(vm, &m)? {
                vm.emit_runtime_warning(m)?;
            }
            Ok(Value::ONE)
        }
        BuiltinId::Exit => {
            let code = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            vm.requested_exit = Some(code);
            Err(format!("\x00EXIT:{}", code))
        }
        BuiltinId::Sleep => {
            ensure_basetime_init(vm);
            if let Some(v) = args.first() {
                let secs = v.to_f64(&vm.heap);
                let slept = match vm.sysops.sleep(secs) {
                    Ok(s) => s,
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        0.0
                    }
                };
                Ok(Value::from_i64(slept.max(0.0) as i64, &mut vm.heap))
            } else {
                let mut total = 0.0f64;
                while !vm.sysops.has_pending_signals() {
                    match vm.sysops.sleep(1.0) {
                        Ok(s) => total += s,
                        Err(e) => {
                            set_os_errno(vm, e.errno());
                            break;
                        }
                    }
                }
                Ok(Value::from_i64(total.max(0.0) as i64, &mut vm.heap))
            }
        }
        BuiltinId::Time => {
            ensure_basetime_init(vm);
            let secs = crate::platform::unix_time_secs();
            Ok(Value::from_i64(secs, &mut vm.heap))
        }
        BuiltinId::Localtime | BuiltinId::Gmtime => {
            let fn_name = if id == BuiltinId::Localtime { "localtime" } else { "gmtime" };
            let ts = if let Some(&v) = args.first() {
                let is_ov = !vm.overloads.is_empty() && vm.is_overloaded(v);
                let f = if is_ov {
                    vm.overload_to_f64(v)?
                } else {
                    v.to_f64(&vm.heap)
                };
                const TIME_LOWER: f64 = -67_768_100_567_755_200.0;
                const TIME_UPPER: f64 = 67_767_976_233_316_800.0;
                if !f.is_finite() || f > TIME_UPPER || f < TIME_LOWER {
                    let wmask = vm.caller_warnings_mask(0);
                    if (wmask & (crate::bytecode::warn_flags::NUMERIC | crate::bytecode::warn_flags::MISC)) != 0 {
                        let fstr = if f.is_finite() {
                            format!("{:.0}", f)
                        } else if is_ov {
                            vm.overload_to_perl_string(v)?
                        } else {
                            v.to_perl_string(&vm.heap, &vm.interner).into_owned()
                        };
                        let dir = if f.is_nan() || f > TIME_UPPER { "too large" } else { "too small" };
                        let file = vm.current_file();
                        let line = vm.current_line();
                        vm.emit_runtime_warning(format!(
                            "{fn_name}({fstr}) {dir} at {file} line {line}.\n"
                        ))?;
                        vm.emit_runtime_warning(format!(
                            "{fn_name}({fstr}) failed at {file} line {line}.\n"
                        ))?;
                    }
                    if ctx == Context::List {
                        vm.list_buf.clear();
                        return Ok(Value::ZERO);
                    }
                    return Ok(Value::UNDEF);
                }
                if is_ov { f.trunc() as i64 } else { v.to_i64(&vm.heap) }
            } else {
                crate::platform::unix_time_secs()
            };
            let (sec, min, hour, mday, mon, year, wday, yday, isdst) = if id == BuiltinId::Localtime {
                let tz_opt = vm.get_env_var_opt("TZ");
                if matches!(tz_opt.as_deref(), Some("UTC" | "GMT" | "UTC0" | "GMT0" | ""))
                    || vm.sysops.env_var("TZ").is_err()
                {
                    let (s, m, h, d, mo, y, wd, yd) = epoch_to_tm(ts);
                    (s, m, h, d, mo, y, wd, yd, 0)
                } else if let Some(tm) =
                    perlrs_sys::platform::os_localtime_r_with_tz(ts, tz_opt.as_deref())
                {
                    tm
                } else {
                    let (s, m, h, d, mo, y, wd, yd) = epoch_to_tm(ts);
                    (s, m, h, d, mo, y, wd, yd, 0)
                }
            } else {
                let (s, m, h, d, mo, y, wd, yd) = epoch_to_tm(ts);
                (s, m, h, d, mo, y, wd, yd, 0)
            };
            if ctx == Context::List {
                vm.list_buf.clear();
                for n in [sec, min, hour, mday, mon, year, wday, yday, isdst] {
                    vm.list_buf.push(Value::from_i48_unchecked(n));
                }
                Ok(Value::from_i48_unchecked(9))
            } else {
                let dnames = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
                let mnames = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
                let s = format!(
                    "{} {} {:2} {:02}:{:02}:{:02} {}",
                    dnames[wday.rem_euclid(7) as usize],
                    mnames[mon.rem_euclid(12) as usize],
                    mday,
                    hour,
                    min,
                    sec,
                    year + 1900
                );
                Ok(vm.heap.alloc_str(s))
            }
        }
        BuiltinId::System => {
            if args.is_empty() && fh_val.is_none() {
                return Ok(Value::ZERO);
            }
            if vm.taint_mode != 0 {
                check_taint_env(vm)?;
                if let Some(f) = fh_val {
                    vm.require_untainted(f, "dependency in system")?;
                }
                check_taint_args(vm, &args, "dependency in system")?;
            }
            vm.heap.flush_all_io();
            let env_overrides = vm.perl_env_overrides();
            let req = if let Some(prog_v) = fh_val {
                let (prog, prog_t) = arg_to_pathname_tainted(vm, prog_v)?;
                if vm.taint_mode != 0 && prog_t {
                    vm.check_taint_op("dependency in system")?;
                }
                let mut rest = Vec::with_capacity(args.len().saturating_sub(1));
                for &a in args.iter().skip(1) {
                    let (s, t) = arg_to_pathname_tainted(vm, a)?;
                    if vm.taint_mode != 0 && t {
                        vm.check_taint_op("dependency in system")?;
                    }
                    rest.push(s);
                }
                CommandSpawnRequest {
                    program: prog,
                    args: rest,
                    cwd: None,
                    env_overrides,
                    stdin: StdioMode::Inherit,
                    stdout: StdioMode::Inherit,
                    stderr: StdioMode::Inherit,
                }
            } else if args.len() == 1 {
                let (cmd, cmd_t) = arg_to_pathname_tainted(vm, args[0])?;
                if vm.taint_mode != 0 && cmd_t {
                    vm.check_taint_op("dependency in system")?;
                }
                build_perl_command_req(&cmd, env_overrides, StdioMode::Inherit, StdioMode::Inherit, StdioMode::Inherit)
            } else {
                let (prog, prog_t) = arg_to_pathname_tainted(vm, args[0])?;
                if vm.taint_mode != 0 && prog_t {
                    vm.check_taint_op("dependency in system")?;
                }
                let mut rest = Vec::with_capacity(args.len().saturating_sub(1));
                for &a in &args[1..] {
                    let (s, t) = arg_to_pathname_tainted(vm, a)?;
                    if vm.taint_mode != 0 && t {
                        vm.check_taint_op("dependency in system")?;
                    }
                    rest.push(s);
                }
                CommandSpawnRequest {
                    program: prog,
                    args: rest,
                    cwd: None,
                    env_overrides,
                    stdin: StdioMode::Inherit,
                    stdout: StdioMode::Inherit,
                    stderr: StdioMode::Inherit,
                }
            };
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            let code: i32 = match vm.sysops.command_spawn(req) {
                Ok(child) => {
                    let cpid = child.id() as i32;
                    let mut out_code = -1i32;
                    loop {
                        match vm.sysops.waitpid(cpid, 0) {
                            Ok((_, raw)) => {
                                std::mem::forget(child);
                                out_code = raw;
                                break;
                            }
                            Err(e) if e.errno() == 4 => {
                                if vm.has_sig_handlers && vm.sysops.has_pending_signals() {
                                    vm.dispatch_pending_signals()?;
                                }
                            }
                            Err(e) => {
                                std::mem::forget(child);
                                set_os_errno(vm, e.errno());
                                break;
                            }
                        }
                    }
                    out_code
                }
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    -1
                }
            };
            #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
            let code: i32 = match vm.sysops.command_spawn(req) {
                Ok(mut child) => match child.wait() {
                    Ok(s) => s.code().unwrap_or(1) << 8,
                    Err(e) => {
                        set_os_errno(vm, e.raw_os_error().unwrap_or(2));
                        -1
                    }
                },
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    -1
                }
            };
            vm.set_global_scalar(SymId::MAIN, SymId::CHILD_ERR, Value::from_i48_unchecked(code as i64));
            Ok(Value::from_i48_unchecked(code as i64))
        }
        BuiltinId::Exec => {
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            {
                if vm.capture_stdout.is_some() {
                    return Err("exec not supported in embedded mode".to_owned());
                }
                if args.is_empty() && fh_val.is_none() {
                    set_os_errno(vm, 2);
                    return Ok(Value::FALSE);
                }
                if vm.taint_mode != 0 {
                    check_taint_env(vm)?;
                    if let Some(f) = fh_val {
                        vm.require_untainted(f, "dependency in exec")?;
                    }
                    check_taint_args(vm, &args, "dependency in exec")?;
                }
                vm.heap.flush_all_io();
                let env_overrides = vm.perl_env_overrides();
                let req = if let Some(prog_v) = fh_val {
                    let (prog, prog_t) = arg_to_pathname_tainted(vm, prog_v)?;
                    if vm.taint_mode != 0 && prog_t {
                        vm.check_taint_op("dependency in exec")?;
                    }
                    let mut rest = Vec::with_capacity(args.len().saturating_sub(1));
                    for &a in args.iter().skip(1) {
                        let (s, t) = arg_to_pathname_tainted(vm, a)?;
                        if vm.taint_mode != 0 && t {
                            vm.check_taint_op("dependency in exec")?;
                        }
                        rest.push(s);
                    }
                    CommandSpawnRequest {
                        program: prog,
                        args: rest,
                        cwd: None,
                        env_overrides,
                        stdin: StdioMode::Inherit,
                        stdout: StdioMode::Inherit,
                        stderr: StdioMode::Inherit,
                    }
                } else if args.len() == 1 {
                    let (cmd, cmd_t) = arg_to_pathname_tainted(vm, args[0])?;
                    if vm.taint_mode != 0 && cmd_t {
                        vm.check_taint_op("dependency in exec")?;
                    }
                    build_perl_command_req(&cmd, env_overrides, StdioMode::Inherit, StdioMode::Inherit, StdioMode::Inherit)
                } else {
                    let (prog, prog_t) = arg_to_pathname_tainted(vm, args[0])?;
                    if vm.taint_mode != 0 && prog_t {
                        vm.check_taint_op("dependency in exec")?;
                    }
                    let mut rest = Vec::with_capacity(args.len().saturating_sub(1));
                    for &a in &args[1..] {
                        let (s, t) = arg_to_pathname_tainted(vm, a)?;
                        if vm.taint_mode != 0 && t {
                            vm.check_taint_op("dependency in exec")?;
                        }
                        rest.push(s);
                    }
                    CommandSpawnRequest {
                        program: prog,
                        args: rest,
                        cwd: None,
                        env_overrides,
                        stdin: StdioMode::Inherit,
                        stdout: StdioMode::Inherit,
                        stderr: StdioMode::Inherit,
                    }
                };
                sync_std_fds_for_exec(vm);
                match vm.sysops.command_spawn(req) {
                    Ok(mut child) => {
                        let status = child.wait();
                        let exit_code = match status {
                            Ok(st) => st.code().unwrap_or_else(|| {
                                st.signal().map(|sig| 128 + sig).unwrap_or(1)
                            }),
                            Err(_) => 1,
                        };
                        let _ = vm.sysops._exit(exit_code);
                        vm.requested_exit = Some(exit_code);
                        Err(format!("\x00EXIT:{exit_code}"))
                    }
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        Ok(Value::FALSE)
                    }
                }
            }
            #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
            {
                Err("exec not supported in embedded mode".to_owned())
            }
        }
        BuiltinId::Stat | BuiltinId::Lstat => {
            let arg = if args.len() > 1 {
                Some(Value::from_i48_unchecked(args.len() as i64))
            } else {
                args.first().copied()
            };
            builtin_stat_or_lstat(vm, id == BuiltinId::Lstat, arg, ctx)
        }
        BuiltinId::Unlink => {
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut n = 0i64;
            if args.is_empty() {
                let (us, us_owned) = read_underscore_maybe_tied(vm)?;
                let ures = (|| -> VmResult<i64> {
                    if vm.taint_mode != 0 {
                        vm.require_untainted(us, "dependency in unlink")?;
                    }
                    let (p, pt) = arg_to_pathname_tainted(vm, us)?;
                    if vm.taint_mode != 0 && pt {
                        vm.check_taint_op("dependency in unlink")?;
                    }
                    if !check_embedded_nul(vm, "unlink", "pathname", &p) {
                        let path = Path::new(&p);
                        if vm.sysops.symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
                            set_os_errno(vm, 21); // EISDIR
                        } else {
                            match vm.sysops.remove_file(path) {
                                Ok(()) => return Ok(1),
                                Err(e) => set_os_errno(vm, e.errno()),
                            }
                        }
                    }
                    Ok(0)
                })();
                if us_owned {
                    vm.heap.release(us);
                }
                n = ures?;
            } else {
                if vm.taint_mode != 0 {
                    check_taint_args(vm, &args, "dependency in unlink")?;
                }
                for a in args {
                    let (p, pt) = arg_to_pathname_tainted(vm, a)?;
                    if vm.taint_mode != 0 && pt {
                        vm.check_taint_op("dependency in unlink")?;
                    }
                    if check_embedded_nul(vm, "unlink", "pathname", &p) {
                        continue;
                    }
                    let path = Path::new(&p);
                    if vm.sysops.symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
                        set_os_errno(vm, 21); // EISDIR
                    } else {
                        match vm.sysops.remove_file(path) {
                            Ok(()) => n += 1,
                            Err(e) => set_os_errno(vm, e.errno()),
                        }
                    }
                }
            }
            Ok(Value::from_i48_unchecked(n))
        }
        BuiltinId::Rename => {
            if args.len() < 2 {
                return Ok(Value::ZERO);
            }
            if vm.taint_mode != 0 {
                check_taint_args(vm, &args, "dependency in rename")?;
            }
            let (a, at) = arg_to_pathname_tainted(vm, args[0])?;
            let (b, bt) = arg_to_pathname_tainted(vm, args[1])?;
            if vm.taint_mode != 0 && (at || bt) {
                vm.check_taint_op("dependency in rename")?;
            }
            match vm.sysops.rename(Path::new(&a), Path::new(&b)) {
                Ok(()) => Ok(Value::ONE),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::FALSE)
                }
            }
        }
        BuiltinId::Mkdir => {
            let (p, p_owned) = read_arg0_or_underscore(vm, &args)?;
            let mres = (|| -> VmResult<Value> {
                if vm.taint_mode != 0 {
                    if args.is_empty() {
                        check_taint_args(vm, &[p], "dependency in mkdir")?;
                    } else {
                        check_taint_args(vm, &args, "dependency in mkdir")?;
                    }
                }
                let (path, pt) = arg_to_pathname_tainted(vm, p)?;
                let mut any_t = pt;
                if let Some(&m_arg) = args.get(1) {
                    let (_, mt) = arg_to_f64_tainted(vm, m_arg)?;
                    any_t |= mt;
                }
                if vm.taint_mode != 0 && any_t {
                    vm.check_taint_op("dependency in mkdir")?;
                }
                match vm.sysops.create_dir(Path::new(&path)) {
                    Ok(()) => Ok(Value::ONE),
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        Ok(Value::FALSE)
                    }
                }
            })();
            if p_owned {
                vm.heap.release(p);
            }
            mres
        }
        BuiltinId::Rmdir => {
            let (p, p_owned) = read_arg0_or_underscore(vm, &args)?;
            let rres = (|| -> VmResult<Value> {
                if vm.taint_mode != 0 {
                    check_taint_args(vm, &[p], "dependency in rmdir")?;
                }
                let (path, pt) = arg_to_pathname_tainted(vm, p)?;
                if vm.taint_mode != 0 && pt {
                    vm.check_taint_op("dependency in rmdir")?;
                }
                match vm.sysops.remove_dir(Path::new(&path)) {
                    Ok(()) => Ok(Value::ONE),
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        Ok(Value::FALSE)
                    }
                }
            })();
            if p_owned {
                vm.heap.release(p);
            }
            rres
        }
        BuiltinId::Chdir => builtin_chdir(vm, &args),
        BuiltinId::Chmod => {
            if args.len() < 2 {
                return Ok(Value::ZERO);
            }
            if vm.taint_mode != 0 {
                check_taint_args(vm, &args, "dependency in chmod")?;
            }
            let (mode_f, mode_t) = arg_to_f64_tainted(vm, args[0])?;
            if vm.taint_mode != 0 && mode_t {
                vm.check_taint_op("dependency in chmod")?;
            }
            #[cfg_attr(not(unix), allow(unused_variables))]
            let mode = if !vm.overloads.is_empty() && vm.is_overloaded(args[0]) {
                mode_f as i64 as u32
            } else {
                args[0].to_i64(&vm.heap) as u32
            };
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut n = 0i64;
            #[cfg(unix)]
            for a in &args[1..] {
                if is_fh_value(vm, *a) {
                    return Err(vm.err_at("The fchmod function is unimplemented"));
                }
                let (p, pt) = arg_to_pathname_tainted(vm, *a)?;
                if vm.taint_mode != 0 && pt {
                    vm.check_taint_op("dependency in chmod")?;
                }
                if check_embedded_nul(vm, "chmod", "pathname", &p) {
                    continue;
                }
                match vm.sysops.set_permissions(Path::new(&p), mode) {
                    Ok(()) => n += 1,
                    Err(e) => set_os_errno(vm, e.errno()),
                }
            }
            Ok(Value::from_i48_unchecked(n))
        }
        BuiltinId::Opendir => {
            if args.len() < 2 {
                return Ok(Value::FALSE);
            }
            check_opendir_handle_conflict(vm, args[0])?;
            let (dir, _) = arg_to_pathname_tainted(vm, args[1])?;
            let mut entries = vec![".".to_owned(), "..".to_owned()];
            let rd = match vm.sysops.read_dir(Path::new(&dir)) {
                Ok(r) => r,
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    return Ok(Value::FALSE);
                }
            };
            for ent in rd {
                if let Some(name) = ent.file_name() {
                    entries.push(name.to_string_lossy().into_owned());
                }
            }
            let abs_dir = vm
                .sysops
                .canonicalize(Path::new(&dir))
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or(dir);
            let mut io = IoObj::from_in_memory_read(Vec::new());
            io.inner = IoInner::DirRead(entries, 0);
            let io_id = vm.heap.alloc(HeapObj::Io(Box::new(io)));
            vm.dir_paths.insert(io_id.0, abs_dir);
            let res = store_fh_arg(vm, args[0], io_id);
            vm.heap.release_id(io_id);
            res?;
            Ok(Value::ONE)
        }
        BuiltinId::Readdir => {
            let Some(&dh) = args.first() else {
                return Ok(Value::UNDEF);
            };
            let Some(io_id) = vm.resolve_io_id(dh) else {
                return Ok(Value::UNDEF);
            };
            if ctx == Context::List {
                let rest = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                    if let IoInner::DirRead(ref entries, ref mut idx) = io.inner {
                        let out = entries[*idx..].to_vec();
                        *idx = entries.len();
                        out
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                };
                vm.list_buf.clear();
                let n = rest.len() as i64;
                for e in rest {
                    let sv = vm.heap.alloc_str(e);
                    let sv = taint_fresh_str(vm, sv);
                    vm.list_buf.push(sv);
                }
                Ok(Value::from_i48_unchecked(n))
            } else {
                let next = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                    if let IoInner::DirRead(ref entries, ref mut idx) = io.inner {
                        if *idx < entries.len() {
                            let s = entries[*idx].clone();
                            *idx += 1;
                            Some(s)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                match next {
                    Some(s) => {
                        let sv = vm.heap.alloc_str(s);
                        Ok(taint_fresh_str(vm, sv))
                    }
                    None => Ok(Value::UNDEF),
                }
            }
        }
        BuiltinId::Closedir => {
            if let Some(&dh) = args.first() {
                if let Some(io_id) = resolve_io_id_ext(vm, dh) {
                    vm.dir_paths.remove(&io_id.0);
                    if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                        if matches!(io.inner, IoInner::Closed) {
                            set_os_errno(vm, 9);
                            return Ok(Value::UNDEF);
                        }
                        io.inner = IoInner::Closed;
                        return Ok(Value::ONE);
                    }
                }
                set_os_errno(vm, 9);
                return Ok(Value::UNDEF);
            }
            Ok(Value::ONE)
        }
        BuiltinId::Glob => {
            let (pat_val, pat_owned) = read_arg0_or_underscore(vm, &args)?;
            let pat_res = (|| -> VmResult<String> {
                if vm.taint_mode != 0 {
                    vm.require_untainted(pat_val, "dependency in glob")?;
                }
                let (pat, pat_t) = arg_to_pathname_tainted(vm, pat_val)?;
                if vm.taint_mode != 0 && pat_t {
                    vm.check_taint_op("dependency in glob")?;
                }
                Ok(pat)
            })();
            if pat_owned {
                vm.heap.release(pat_val);
            }
            let pat = pat_res?;
            if check_embedded_nul(vm, "glob", "pattern", &pat) {
                if ctx == Context::List {
                    vm.list_buf.clear();
                    return Ok(Value::ZERO);
                }
                return Ok(Value::UNDEF);
            }
            if ctx == Context::List {
                crate::stdlib::require_module(vm, "File::Glob")?;
                let results = simple_glob(
                    vm.sysops.as_ref(),
                    &pat,
                    vm.budget.max_arr_len,
                    vm.budget.max_str_bytes,
                )?;
                let res_bytes = results
                    .capacity()
                    .saturating_mul(std::mem::size_of::<String>())
                    .saturating_add(
                        results
                            .iter()
                            .map(|s| s.capacity().saturating_add(32))
                            .fold(0usize, usize::saturating_add),
                    );
                vm.check_heap_budget_add(res_bytes)?;
                let n = results.len() as i64;
                vm.list_buf.clear();
                for r in results {
                    let sv = vm.heap.alloc_str(r);
                    let sv = taint_fresh_str(vm, sv);
                    vm.list_buf.push(sv);
                }
                Ok(Value::from_i48_unchecked(n))
            } else {
                let key = vm.current_callsite_key();
                if !vm.glob_iters.contains_key(&key) {
                    crate::stdlib::require_module(vm, "File::Glob")?;
                    let results = simple_glob(
                        vm.sysops.as_ref(),
                        &pat,
                        vm.budget.max_arr_len,
                        vm.budget.max_str_bytes,
                    )?;
                    let iter_bytes = results
                        .capacity()
                        .saturating_mul(std::mem::size_of::<String>())
                        .saturating_add(
                            results
                                .iter()
                                .map(|s| s.capacity().saturating_add(32))
                                .fold(0usize, usize::saturating_add),
                        );
                    vm.check_heap_budget_add(iter_bytes)?;
                    vm.glob_iters_bytes = vm.glob_iters_bytes.saturating_add(iter_bytes);
                    vm.glob_iters.insert(key, results.into_iter());
                }
                let next_item = vm.glob_iters.get_mut(&key).and_then(|it| it.next());
                match next_item {
                    Some(s) => {
                        vm.glob_iters_bytes = vm
                            .glob_iters_bytes
                            .saturating_sub(s.capacity().saturating_add(32));
                        let sv = vm.heap.alloc_str(s);
                        Ok(taint_fresh_str(vm, sv))
                    }
                    None => {
                        vm.glob_iters.remove(&key);
                        vm.resync_glob_iters_bytes();
                        Ok(Value::UNDEF)
                    }
                }
            }
        }
        BuiltinId::Pos => builtin_pos_cold(vm, &args),
        BuiltinId::Vec => builtin_vec(vm, &args),
        BuiltinId::Tie => builtin_tie(vm, &args),
        BuiltinId::Untie => builtin_untie(vm, &args),
        BuiltinId::Tied => builtin_tied(vm, &args),
        BuiltinId::Prototype => builtin_prototype(vm, &args),
        BuiltinId::Fork => builtin_fork(vm),
        BuiltinId::Wait => builtin_wait(vm),
        BuiltinId::Waitpid => builtin_waitpid(vm, &args),
        BuiltinId::Pipe => builtin_pipe(vm, &args),
        BuiltinId::Kill => builtin_kill(vm, &args),
        BuiltinId::Alarm => {
            let secs = args
                .first()
                .map(|v| v.to_i64(&vm.heap).max(0) as u32)
                .unwrap_or(0);
            match vm.sysops.alarm(secs) {
                Ok(prev) => Ok(Value::from_i64(prev as i64, &mut vm.heap)),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        }
        BuiltinId::Fileno => {
            let Some(&fh) = args.first() else {
                return Ok(Value::UNDEF);
            };
            let Some(io_id) = resolve_io_id_ext(vm, fh) else {
                return Ok(Value::UNDEF);
            };
            if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
                let fn_sym = vm.interner.intern("FILENO");
                if let Some(res) = call_tied_method_opt(vm, tie_obj, fn_sym, &[], Context::Scalar) {
                    return res;
                }
                return Ok(Value::UNDEF);
            }
            let (fd_opt, is_dir) = match vm.heap.get(io_id) {
                Some(HeapObj::Io(io)) => (io.fileno(), matches!(io.inner, IoInner::DirRead(_, _))),
                _ => (None, false),
            };
            match fd_opt {
                Some(fd) => Ok(Value::from_i48_unchecked(fd as i64)),
                None => {
                    if is_dir {
                        set_os_errno(vm, if cfg!(target_os = "macos") { 78 } else { 38 });
                    }
                    Ok(Value::UNDEF)
                }
            }
        }
        BuiltinId::Flock => {
            let Some(&fh) = args.first() else {
                set_os_errno(vm, 9);
                return Ok(Value::FALSE);
            };
            let Some(io_id) = resolve_io_id_ext(vm, fh) else {
                set_os_errno(vm, 9);
                return Ok(Value::FALSE);
            };
            let op = args.get(1).map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            let fd_opt = match vm.heap.get(io_id) {
                Some(HeapObj::Io(io)) => io.fileno(),
                _ => None,
            };
            let Some(fd) = fd_opt else {
                set_os_errno(vm, 9);
                return Ok(Value::FALSE);
            };
            match vm.sysops.flock(fd, op) {
                Ok(()) => Ok(Value::ONE),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::FALSE)
                }
            }
        }
        BuiltinId::Sysopen => builtin_sysopen(vm, &args),
        other => call_builtin_ext(vm, other, args, fh_val, ctx),
    }
}

#[inline(never)]
fn call_builtin_ext(
    vm: &mut Vm,
    id: BuiltinId,
    args: Vec<Value>,
    fh_val: Option<Value>,
    ctx: Context,
) -> VmResult<Value> {
    match id {
        BuiltinId::Sysread => builtin_sysread(vm, &args),
        BuiltinId::Syswrite => builtin_syswrite(vm, &args),
        BuiltinId::Sysseek => builtin_sysseek(vm, &args),
        BuiltinId::Socket => builtin_socket(vm, &args),
        BuiltinId::Bind => builtin_bind(vm, &args),
        BuiltinId::Listen => builtin_listen(vm, &args),
        BuiltinId::Accept => builtin_accept(vm, &args),
        BuiltinId::Connect => builtin_connect(vm, &args),
        BuiltinId::Setsockopt => builtin_setsockopt(vm, &args),
        BuiltinId::Getsockopt => builtin_getsockopt(vm, &args),
        BuiltinId::Getsockname => builtin_getsockname(vm, &args, false),
        BuiltinId::Getpeername => builtin_getsockname(vm, &args, true),
        BuiltinId::Shutdown => builtin_shutdown(vm, &args),
        BuiltinId::Send => builtin_send(vm, &args),
        BuiltinId::Recv => builtin_recv(vm, &args),
        BuiltinId::Socketpair => builtin_socketpair(vm, &args),
        BuiltinId::Getppid => Ok(Value::from_i64(platform_getppid(), &mut vm.heap)),
        BuiltinId::Rewinddir => builtin_rewinddir(vm, &args),
        BuiltinId::Seekdir => builtin_seekdir(vm, &args),
        BuiltinId::Telldir => builtin_telldir(vm, &args),
        BuiltinId::Times => builtin_times(vm, ctx),
        BuiltinId::Getlogin => match vm.sysops.getlogin() {
            Ok(Some(s)) => Ok(vm.heap.alloc_str(s)),
            Ok(None) => Ok(Value::UNDEF),
            Err(e) => {
                set_os_errno(vm, e.errno());
                Ok(Value::UNDEF)
            }
        },
        BuiltinId::Getpgrp => {
            let pid = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            match vm.sysops.getpgrp(pid) {
                Ok(pg) => Ok(Value::from_i64(pg as i64, &mut vm.heap)),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        }
        BuiltinId::Setpgrp => {
            if vm.taint_mode != 0 {
                check_taint_args(vm, &args, "dependency in setpgrp")?;
            }
            let (pid, pid_t) = match args.first() {
                Some(&v) => {
                    let (f, t) = arg_to_f64_tainted(vm, v)?;
                    let n = if !vm.overloads.is_empty() && vm.is_overloaded(v) { f as i64 } else { v.to_i64(&vm.heap) };
                    (n as i32, t)
                }
                None => (0, false),
            };
            let (pgrp, pgrp_t) = match args.get(1) {
                Some(&v) => {
                    let (f, t) = arg_to_f64_tainted(vm, v)?;
                    let n = if !vm.overloads.is_empty() && vm.is_overloaded(v) { f as i64 } else { v.to_i64(&vm.heap) };
                    (n as i32, t)
                }
                None => (0, false),
            };
            if vm.taint_mode != 0 && (pid_t || pgrp_t) {
                vm.check_taint_op("dependency in setpgrp")?;
            }
            match vm.sysops.setpgrp(pid, pgrp) {
                Ok(()) => Ok(Value::ONE),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        }
        BuiltinId::Getpriority => {
            let which = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            let who = args.get(1).map(|v| v.to_i64(&vm.heap) as u32).unwrap_or(0);
            match vm.sysops.getpriority(which, who) {
                Ok(p) => Ok(Value::from_i64(p as i64, &mut vm.heap)),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        }
        BuiltinId::Setpriority => {
            if vm.taint_mode != 0 {
                check_taint_args(vm, &args, "dependency in setpriority")?;
            }
            let (which, t0) = match args.first() {
                Some(&v) => {
                    let (f, t) = arg_to_f64_tainted(vm, v)?;
                    let n = if !vm.overloads.is_empty() && vm.is_overloaded(v) { f as i64 } else { v.to_i64(&vm.heap) };
                    (n as i32, t)
                }
                None => (0, false),
            };
            let (who, t1) = match args.get(1) {
                Some(&v) => {
                    let (f, t) = arg_to_f64_tainted(vm, v)?;
                    let n = if !vm.overloads.is_empty() && vm.is_overloaded(v) { f as i64 } else { v.to_i64(&vm.heap) };
                    (n as u32, t)
                }
                None => (0, false),
            };
            let (prio, t2) = match args.get(2) {
                Some(&v) => {
                    let (f, t) = arg_to_f64_tainted(vm, v)?;
                    let n = if !vm.overloads.is_empty() && vm.is_overloaded(v) { f as i64 } else { v.to_i64(&vm.heap) };
                    (n as i32, t)
                }
                None => (0, false),
            };
            if vm.taint_mode != 0 && (t0 || t1 || t2) {
                vm.check_taint_op("dependency in setpriority")?;
            }
            match vm.sysops.setpriority(which, who, prio) {
                Ok(()) => Ok(Value::ONE),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        }
        BuiltinId::Chroot => {
            let (pv, pv_owned) = read_arg0_or_underscore(vm, &args)?;
            let cres = (|| -> VmResult<Value> {
                if vm.taint_mode != 0 {
                    check_taint_args(vm, &[pv], "dependency in chroot")?;
                }
                let (path, pt) = arg_to_pathname_tainted(vm, pv)?;
                if vm.taint_mode != 0 && pt {
                    vm.check_taint_op("dependency in chroot")?;
                }
                match vm.sysops.chroot(Path::new(&path)) {
                    Ok(()) => Ok(Value::ONE),
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        Ok(Value::ZERO)
                    }
                }
            })();
            if pv_owned {
                vm.heap.release(pv);
            }
            cres
        }
        BuiltinId::Crypt => {
            let plain = if let Some(&v) = args.first() {
                if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                    vm.overload_to_perl_string(v)?
                } else {
                    v.to_perl_string(&vm.heap, &vm.interner).into_owned()
                }
            } else {
                String::new()
            };
            let salt = if let Some(&v) = args.get(1) {
                if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                    vm.overload_to_perl_string(v)?
                } else {
                    v.to_perl_string(&vm.heap, &vm.interner).into_owned()
                }
            } else {
                String::new()
            };
            if plain.chars().any(|c| (c as u32) > 0xFF) || salt.chars().any(|c| (c as u32) > 0xFF) {
                return Err("Wide character in crypt\n".to_owned());
            }
            let res = vm.heap.alloc_str(crate::perlfunc_ext::perl_crypt(&plain, &salt));
            Ok(maybe_taint_result(vm, res, &args))
        }
        BuiltinId::Ioctl => builtin_ioctl(vm, &args),
        BuiltinId::Syscall => builtin_syscall(vm, &args),
        BuiltinId::Getpwent => {
            let e = vm.sysops.getpw(PwQuery::NextEnt).ok().flatten();
            Ok(pw_to_perl(vm, e, ctx, false))
        }
        BuiltinId::Getpwnam => {
            let name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
            let e = vm.sysops.getpw(PwQuery::ByName(&name)).ok().flatten();
            Ok(pw_to_perl(vm, e, ctx, true))
        }
        BuiltinId::Getpwuid => {
            let uid = args.first().map(|v| v.to_i64(&vm.heap) as u32).unwrap_or(0);
            let e = vm.sysops.getpw(PwQuery::ByUid(uid)).ok().flatten();
            Ok(pw_to_perl(vm, e, ctx, false))
        }
        BuiltinId::Setpwent => {
            let _ = vm.sysops.getpw(PwQuery::SetEnt);
            Ok(Value::ONE)
        }
        BuiltinId::Endpwent => {
            let _ = vm.sysops.getpw(PwQuery::EndEnt);
            Ok(Value::ONE)
        }
        BuiltinId::Getgrent => {
            let e = vm.sysops.getgr(GrQuery::NextEnt).ok().flatten();
            Ok(gr_to_perl(vm, e, ctx, false))
        }
        BuiltinId::Getgrnam => {
            let name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
            let e = vm.sysops.getgr(GrQuery::ByName(&name)).ok().flatten();
            Ok(gr_to_perl(vm, e, ctx, true))
        }
        BuiltinId::Getgrgid => {
            let gid = args.first().map(|v| v.to_i64(&vm.heap) as u32).unwrap_or(0);
            let e = vm.sysops.getgr(GrQuery::ByGid(gid)).ok().flatten();
            Ok(gr_to_perl(vm, e, ctx, false))
        }
        BuiltinId::Setgrent => {
            let _ = vm.sysops.getgr(GrQuery::SetEnt);
            Ok(Value::ONE)
        }
        BuiltinId::Endgrent => {
            let _ = vm.sysops.getgr(GrQuery::EndEnt);
            Ok(Value::ONE)
        }
        BuiltinId::Gethostent => {
            let e = vm.sysops.gethost(HostQuery::NextEnt).ok().flatten();
            Ok(host_to_perl(vm, e, ctx, false))
        }
        BuiltinId::Gethostbyname => {
            let name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
            let e = vm.sysops.gethost(HostQuery::ByName(&name)).ok().flatten();
            Ok(host_to_perl(vm, e, ctx, true))
        }
        BuiltinId::Gethostbyaddr => {
            let raw = if let Some(v) = args.first() {
                let s = v.to_perl_string(&vm.heap, &vm.interner);
                if s.chars().any(|c| (c as u32) > 0xFF) {
                    return Err(vm.err_at("Wide character in gethostbyaddr"));
                }
                perl_str_to_raw_bytes(&s, false)
            } else {
                Vec::new()
            };
            let e = vm.sysops.gethost(HostQuery::ByAddr(&raw)).ok().flatten();
            Ok(host_to_perl(vm, e, ctx, false))
        }
        BuiltinId::Sethostent => {
            let _ = vm.sysops.gethost(HostQuery::SetEnt);
            Ok(Value::ONE)
        }
        BuiltinId::Endhostent => {
            let _ = vm.sysops.gethost(HostQuery::EndEnt);
            Ok(Value::ONE)
        }
        BuiltinId::Getnetent => {
            let e = vm.sysops.getnet(NetQuery::NextEnt).ok().flatten();
            Ok(net_to_perl(vm, e, ctx, false))
        }
        BuiltinId::Getnetbyname => {
            let name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
            let e = vm.sysops.getnet(NetQuery::ByName(&name)).ok().flatten();
            Ok(net_to_perl(vm, e, ctx, true))
        }
        BuiltinId::Getnetbyaddr => {
            let net = args.first().map(|v| v.to_i64(&vm.heap) as u32).unwrap_or(0);
            let e = vm.sysops.getnet(NetQuery::ByAddr(net)).ok().flatten();
            Ok(net_to_perl(vm, e, ctx, false))
        }
        BuiltinId::Setnetent => {
            let _ = vm.sysops.getnet(NetQuery::SetEnt);
            Ok(Value::ONE)
        }
        BuiltinId::Endnetent => {
            let _ = vm.sysops.getnet(NetQuery::EndEnt);
            Ok(Value::ONE)
        }
        BuiltinId::Getprotoent => {
            let e = vm.sysops.getproto(ProtoQuery::NextEnt).ok().flatten();
            Ok(proto_to_perl(vm, e, ctx, false))
        }
        BuiltinId::Getprotobyname => {
            let name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
            let e = vm.sysops.getproto(ProtoQuery::ByName(&name)).ok().flatten();
            Ok(proto_to_perl(vm, e, ctx, true))
        }
        BuiltinId::Getprotobynumber => {
            let num = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            let e = vm.sysops.getproto(ProtoQuery::ByNumber(num)).ok().flatten();
            Ok(proto_to_perl(vm, e, ctx, false))
        }
        BuiltinId::Setprotoent => {
            let _ = vm.sysops.getproto(ProtoQuery::SetEnt);
            Ok(Value::ONE)
        }
        BuiltinId::Endprotoent => {
            let _ = vm.sysops.getproto(ProtoQuery::EndEnt);
            Ok(Value::ONE)
        }
        BuiltinId::Getservent => {
            let e = vm.sysops.getserv(ServQuery::NextEnt).ok().flatten();
            Ok(serv_to_perl(vm, e, ctx, false))
        }
        BuiltinId::Getservbyname => {
            let name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
            let proto = args.get(1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
            let e = vm.sysops.getserv(ServQuery::ByName(&name, &proto)).ok().flatten();
            Ok(serv_to_perl(vm, e, ctx, true))
        }
        BuiltinId::Getservbyport => {
            let port = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            let proto = args.get(1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
            let e = vm.sysops.getserv(ServQuery::ByPort(port, &proto)).ok().flatten();
            Ok(serv_to_perl(vm, e, ctx, false))
        }
        BuiltinId::Setservent => {
            let _ = vm.sysops.getserv(ServQuery::SetEnt);
            Ok(Value::ONE)
        }
        BuiltinId::Endservent => {
            let _ = vm.sysops.getserv(ServQuery::EndEnt);
            Ok(Value::ONE)
        }
        BuiltinId::Shmget => {
            let key = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            let size = args.get(1).map(|v| v.to_i64(&vm.heap).max(0) as usize).unwrap_or(0);
            let flags = args.get(2).map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            match vm.sysops.shm_op(ShmOp::Get { key, size, flags }) {
                Ok(IpcOutput::Int(id)) => Ok(Value::from_i64(id as i64, &mut vm.heap)),
                Ok(_) => Ok(Value::UNDEF),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        }
        BuiltinId::Shmctl => builtin_shmctl(vm, &args),
        BuiltinId::Shmread => builtin_shmread(vm, &args),
        BuiltinId::Shmwrite => builtin_shmwrite(vm, &args),
        BuiltinId::Semget => {
            let key = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            let nsems = args.get(1).map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(1);
            let flags = args.get(2).map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            match vm.sysops.sem_op(SemOp::Get { key, nsems, flags }) {
                Ok(IpcOutput::Int(id)) => Ok(Value::from_i64(id as i64, &mut vm.heap)),
                Ok(_) => Ok(Value::UNDEF),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        }
        BuiltinId::Semctl => {
            let id = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            let semnum = args.get(1).map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            let cmd = args.get(2).map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly",
            ))]
            const CMD_GETALL: i32 = 6;
            #[cfg(not(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly",
            )))]
            const CMD_GETALL: i32 = 13;
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly",
            ))]
            const CMD_SETALL: i32 = 9;
            #[cfg(not(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                target_os = "dragonfly",
            )))]
            const CMD_SETALL: i32 = 17;
            const CMD_IPC_STAT: i32 = 2;
            const CMD_IPC_SET: i32 = 1;
            if cmd == CMD_SETALL || cmd == CMD_IPC_SET {
                let arg_v = args.get(3).map(|&v| read_lvalue_slot(vm, v)).unwrap_or(Value::UNDEF);
                let s = arg_v.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if s.chars().any(|c| (c as u32) > 0xFF) {
                    return Err(vm.err_at("Wide character in semctl"));
                }
                let mut raw = perl_str_to_raw_bytes(&s, false);
                match vm.sysops.sem_op(SemOp::Ctl {
                    id,
                    semnum,
                    cmd,
                    val: 0,
                    buf: Some(&mut raw),
                }) {
                    Ok(IpcOutput::Int(0)) => Ok(vm.heap.alloc_str("0 but true".to_owned())),
                    Ok(IpcOutput::Int(rc)) => Ok(Value::from_i64(rc as i64, &mut vm.heap)),
                    Ok(_) => Ok(Value::UNDEF),
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        Ok(Value::UNDEF)
                    }
                }
            } else if cmd == CMD_GETALL || cmd == CMD_IPC_STAT {
                let ds_len = perlrs_sys::sysops::semid_ds_size();
                if ds_len == 0 {
                    set_os_errno(vm, 38);
                    return Ok(Value::UNDEF);
                }
                let mut stat_buf = vec![0u8; ds_len];
                if cmd == CMD_IPC_STAT {
                    match vm.sysops.sem_op(SemOp::Ctl {
                        id,
                        semnum,
                        cmd,
                        val: 0,
                        buf: Some(&mut stat_buf),
                    }) {
                        Ok(IpcOutput::Int(rc)) => {
                            if let Some(&a3) = args.get(3) {
                                write_lvalue_cell_str(vm, a3, raw_bytes_to_perl_str(&stat_buf))?;
                            }
                            if rc == 0 {
                                Ok(vm.heap.alloc_str("0 but true".to_owned()))
                            } else {
                                Ok(Value::from_i64(rc as i64, &mut vm.heap))
                            }
                        }
                        Ok(_) => Ok(Value::UNDEF),
                        Err(e) => {
                            set_os_errno(vm, e.errno());
                            Ok(Value::UNDEF)
                        }
                    }
                } else {
                    // Query exact nsems via IPC_STAT using `libc::semid_ds` layout.
                    let nsems: usize = if vm
                        .sysops
                        .sem_op(SemOp::Ctl {
                            id,
                            semnum: 0,
                            cmd: CMD_IPC_STAT,
                            val: 0,
                            buf: Some(&mut stat_buf),
                        })
                        .is_ok()
                    {
                        perlrs_sys::sysops::semid_ds_nsems(&stat_buf).unwrap_or(64)
                    } else {
                        64
                    };
                    let mut buf = vec![0u8; nsems.clamp(1, 65535) * 2];
                    match vm.sysops.sem_op(SemOp::Ctl {
                        id,
                        semnum,
                        cmd,
                        val: 0,
                        buf: Some(&mut buf),
                    }) {
                        Ok(IpcOutput::Int(rc)) => {
                            if let Some(&a3) = args.get(3) {
                                write_lvalue_cell_str(vm, a3, raw_bytes_to_perl_str(&buf))?;
                            }
                            if rc == 0 {
                                Ok(vm.heap.alloc_str("0 but true".to_owned()))
                            } else {
                                Ok(Value::from_i64(rc as i64, &mut vm.heap))
                            }
                        }
                        Ok(_) => Ok(Value::UNDEF),
                        Err(e) => {
                            set_os_errno(vm, e.errno());
                            Ok(Value::UNDEF)
                        }
                    }
                }
            } else {
                let arg_v = args.get(3).map(|&v| read_lvalue_slot(vm, v)).unwrap_or(Value::UNDEF);
                let val = arg_v.to_i64(&vm.heap).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
                match vm.sysops.sem_op(SemOp::Ctl {
                    id,
                    semnum,
                    cmd,
                    val,
                    buf: None,
                }) {
                    Ok(IpcOutput::Int(0)) => Ok(vm.heap.alloc_str("0 but true".to_owned())),
                    Ok(IpcOutput::Int(rc)) => Ok(Value::from_i64(rc as i64, &mut vm.heap)),
                    Ok(_) => Ok(Value::UNDEF),
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        Ok(Value::UNDEF)
                    }
                }
            }
        }
        BuiltinId::Semop => {
            let id = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            let s = args
                .get(1)
                .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
                .unwrap_or_default();
            if s.chars().any(|c| (c as u32) > 0xFF) {
                return Err(vm.err_at("Wide character in semop"));
            }
            let mut raw = perl_str_to_raw_bytes(&s, false);
            match vm.sysops.sem_op(SemOp::Op { id, ops_bytes: &mut raw }) {
                Ok(_) => Ok(Value::ONE),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::FALSE)
                }
            }
        }
        BuiltinId::Msgget => {
            let key = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            let flags = args.get(1).map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            match vm.sysops.msg_op(MsgOp::Get { key, flags }) {
                Ok(IpcOutput::Int(id)) => Ok(Value::from_i64(id as i64, &mut vm.heap)),
                Ok(_) => Ok(Value::UNDEF),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        }
        BuiltinId::Msgctl => builtin_msgctl(vm, &args),
        BuiltinId::Msgsnd => {
            let id = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            let raw = args
                .get(1)
                .map(|v| perl_str_to_raw_bytes(&v.to_perl_string(&vm.heap, &vm.interner), false))
                .unwrap_or_default();
            let flags = args.get(2).map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
            match vm.sysops.msg_op(MsgOp::Snd { id, msg: &raw, flags }) {
                Ok(_) => Ok(Value::ONE),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::FALSE)
                }
            }
        }
        BuiltinId::Msgrcv => builtin_msgrcv(vm, &args),
        BuiltinId::Format => {
            if args.len() >= 2 {
                let fname = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
                let (mut pkg, sym) = split_pkg_sym(vm, &fname);
                if !fname.contains("::")
                    && !fname.contains('\'')
                    && matches!(
                        fname.as_str(),
                        "STDOUT" | "STDERR" | "STDIN" | "ARGV" | "ARGVOUT" | "ENV" | "INC" | "SIG" | "_"
                    )
                {
                    pkg = SymId::MAIN;
                }
                let sks = vm.interner.resolve(sym).to_owned();
                vm.check_stash_write_allowed(pkg, &sks)?;
                let closure = args[1];
                vm.heap.retain(closure);
                if let Some(old) = vm.formats.insert((pkg, sym), closure) {
                    vm.heap.release(old);
                    let wmask = vm.caller_warnings_mask(0);
                    let warn_flag = vm
                        .get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG)
                        .is_truthy(&vm.heap);
                    if (warn_flag || (wmask & crate::bytecode::warn_flags::REDEFINE) != 0)
                        && (wmask & crate::bytecode::warn_flags::REDEFINE_OFF) == 0
                    {
                        let disp_name = if pkg == SymId::MAIN {
                            sks.clone()
                        } else {
                            format!("{}::{}", vm.interner.resolve(pkg), sks)
                        };
                        let wmsg = format!(
                            "Format {} redefined at {} line {}.\n",
                            disp_name,
                            vm.current_file(),
                            vm.current_line()
                        );
                        let _ = vm.emit_runtime_warning(wmsg);
                    }
                }
                let gid = vm.get_or_create_glob(pkg, sym);
                if let Some(cid) = closure.as_heap() {
                    vm.heap.retain_id(cid);
                    let old_fmt = if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(gid) {
                        g.format.replace(cid)
                    } else {
                        None
                    };
                    if let Some(of) = old_fmt {
                        vm.heap.release_id(of);
                    }
                }
            }
            Ok(Value::ONE)
        }
        BuiltinId::Formline => builtin_formline(vm, &args),
        BuiltinId::Write => builtin_write(vm, &args, fh_val),
        BuiltinId::Dbmopen => builtin_dbmopen(vm, &args),
        BuiltinId::Dbmclose => builtin_untie(vm, &args),
        BuiltinId::Readpipe => builtin_readpipe(vm, &args, ctx),
        BuiltinId::Reset => {
            if args.is_empty() {
                vm.reset_match_once_in_current_pkg();
            } else {
                let spec = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
                vm.reset_pkg_globals(&spec)?;
            }
            Ok(Value::ONE)
        }
        BuiltinId::Study => Ok(Value::ONE),
        BuiltinId::Lock => {
            let v = args.first().copied().unwrap_or(Value::UNDEF);
            vm.heap.retain(v);
            Ok(v)
        }
        BuiltinId::Dump => builtin_dump(vm, &args),
        BuiltinId::Import => Ok(Value::ONE),
        BuiltinId::Chown => builtin_chown(vm, &args),
        BuiltinId::Fcntl => builtin_fcntl(vm, &args),
        BuiltinId::Link => {
            if args.len() < 2 {
                set_os_errno(vm, 22);
                return Ok(Value::FALSE);
            }
            if vm.taint_mode != 0 {
                check_taint_args(vm, &args, "dependency in link")?;
            }
            let (old, ot) = arg_to_pathname_tainted(vm, args[0])?;
            let (new, nt) = arg_to_pathname_tainted(vm, args[1])?;
            if vm.taint_mode != 0 && (ot || nt) {
                vm.check_taint_op("dependency in link")?;
            }
            match vm.sysops.link(Path::new(&old), Path::new(&new)) {
                Ok(()) => Ok(Value::ONE),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::FALSE)
                }
            }
        }
        BuiltinId::Symlink => {
            if args.len() < 2 {
                set_os_errno(vm, 22);
                return Ok(Value::FALSE);
            }
            if vm.taint_mode != 0 {
                check_taint_args(vm, &args, "dependency in symlink")?;
            }
            let (old, ot) = arg_to_pathname_tainted(vm, args[0])?;
            let (new, nt) = arg_to_pathname_tainted(vm, args[1])?;
            if vm.taint_mode != 0 && (ot || nt) {
                vm.check_taint_op("dependency in symlink")?;
            }
            match vm.sysops.symlink(Path::new(&old), Path::new(&new)) {
                Ok(()) => Ok(Value::ONE),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::FALSE)
                }
            }
        }
        BuiltinId::Readlink => {
            let (path_v, path_owned) = read_arg0_or_underscore(vm, &args)?;
            let path_res = arg_to_pathname_tainted(vm, path_v);
            if path_owned {
                vm.heap.release(path_v);
            }
            let (path, _) = path_res?;
            match vm.sysops.read_link(Path::new(&path)) {
                Ok(target) => {
                    let sv = vm.heap.alloc_str(target.to_string_lossy().into_owned());
                    Ok(taint_fresh_str(vm, sv))
                }
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        }
        BuiltinId::Truncate => builtin_truncate(vm, &args),
        BuiltinId::Umask => {
            if vm.taint_mode != 0 {
                check_taint_args(vm, &args, "dependency in umask")?;
            }
            let mask = if let Some(&v) = args.first() {
                let (f, mt) = arg_to_f64_tainted(vm, v)?;
                if vm.taint_mode != 0 && mt {
                    vm.check_taint_op("dependency in umask")?;
                }
                let n = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                    f as i64 as u32
                } else {
                    v.to_i64(&vm.heap) as u32
                };
                Some(n)
            } else {
                None
            };
            match vm.sysops.umask(mask) {
                Ok(prev) => Ok(Value::from_i64(prev as i64, &mut vm.heap)),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        }
        BuiltinId::Utime => builtin_utime(vm, &args),
        _ => unreachable!(),
    }
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
#[cold]
#[inline(never)]
fn platform_getppid() -> i64 {
    std::os::unix::process::parent_id() as i64
}

#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
#[cold]
#[inline(never)]
fn platform_getppid() -> i64 {
    1
}

enum TieTarget {
    Scalar(GcId),
    Array(GcId),
    Hash(GcId),
    Handle(GcId),
}

#[inline(never)]
fn resolve_tie_target(vm: &mut Vm, v: Value, create_handle_io: bool) -> VmResult<Option<TieTarget>> {
    if let Some((b, l)) = v.as_small_str() {
        let name = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
        if let Some(io_id) = vm.resolve_io_id(v) {
            return Ok(Some(TieTarget::Handle(io_id)));
        }
        if create_handle_io {
            let (pkg, sym) = split_pkg_sym(vm, name);
            vm.check_stash_new_glob_allowed(pkg, sym)?;
            let io_id = vm.heap.alloc_io(IoObj::from_in_memory_read(Vec::new()));
            vm.set_glob_io(pkg, sym, io_id);
            vm.heap.release_id(io_id);
            return Ok(Some(TieTarget::Handle(io_id)));
        }
        return Ok(None);
    }
    let Some(raw_id) = v.as_heap() else {
        return Ok(None);
    };
    let id = match vm.heap.get(raw_id) {
        Some(HeapObj::ScalarCell(_)) => raw_id,
        Some(HeapObj::Ref(tid)) => *tid,
        Some(HeapObj::WeakRef(tid, gen)) if vm.heap.is_alive_gen(*tid, *gen) => *tid,
        Some(_) => raw_id,
        None => return Ok(None),
    };
    let Some(obj) = vm.heap.get(id) else {
        return Ok(None);
    };
    match obj {
        HeapObj::ScalarCell(inner) => {
            let inner = *inner;
            if let Some(iid) = inner.as_heap() {
                if matches!(vm.heap.get(iid), Some(HeapObj::Io(_))) {
                    return Ok(Some(TieTarget::Handle(iid)));
                }
            }
            Ok(Some(TieTarget::Scalar(id)))
        }
        HeapObj::LvalueElem { .. } => {
            let elem = vm.deref_lvalue_elem(Value::from_heap(id));
            if let Some(cid) = elem.as_heap() {
                if matches!(vm.heap.get(cid), Some(HeapObj::ScalarCell(_))) {
                    return Ok(Some(TieTarget::Scalar(cid)));
                }
            }
            Ok(None)
        }
        HeapObj::Array(_) => Ok(Some(TieTarget::Array(id))),
        HeapObj::Hash(_) => Ok(Some(TieTarget::Hash(id))),
        HeapObj::Io(_) => Ok(Some(TieTarget::Handle(id))),
        HeapObj::Glob(g) => {
            if let Some(io_id) = g.io {
                Ok(Some(TieTarget::Handle(io_id)))
            } else if create_handle_io {
                let (pkg, sym) = (g.package, g.name);
                if vm.stashes.get(&(pkg, sym)) == Some(&id) {
                    let io_id = vm.heap.alloc_io(IoObj::from_in_memory_read(Vec::new()));
                    vm.set_glob_io(pkg, sym, io_id);
                    vm.heap.release_id(io_id);
                    Ok(Some(TieTarget::Handle(io_id)))
                } else {
                    let io_id = vm.heap.alloc_io(IoObj::from_in_memory_read(Vec::new()));
                    set_glob_obj_io(vm, id, io_id);
                    vm.heap.release_id(io_id);
                    Ok(Some(TieTarget::Handle(io_id)))
                }
            } else {
                Ok(None)
            }
        }
        HeapObj::Str(name) => {
            let name = name.clone();
            if let Some(io_id) = vm.resolve_io_id(v) {
                return Ok(Some(TieTarget::Handle(io_id)));
            }
            if create_handle_io {
                let (pkg, sym) = split_pkg_sym(vm, &name);
                vm.check_stash_new_glob_allowed(pkg, sym)?;
                let io_id = vm.heap.alloc_io(IoObj::from_in_memory_read(Vec::new()));
                vm.set_glob_io(pkg, sym, io_id);
                vm.heap.release_id(io_id);
                return Ok(Some(TieTarget::Handle(io_id)));
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

#[inline(never)]
fn is_builtin_ref_context(vm: &Vm) -> bool {
    use crate::bytecode::Op;
    let Some(frame) = vm.frames.last() else {
        return false;
    };
    let Some(sub) = vm.subs.get(frame.func_id as usize) else {
        return false;
    };
    let call_ip = frame.ip.saturating_sub(1);
    let Some(Op::CallBuiltin { dst, .. }) = sub.ops.get(call_ip).copied() else {
        return false;
    };
    if matches!(
        sub.ops.get(frame.ip).copied(),
        Some(Op::MakeScalarRef { src, .. } | Op::MakeRef { src, .. }) if src == dst
    ) {
        return true;
    }
    if let Some(Op::NewArrayFromList { dst: arr_r }) = sub.ops.get(frame.ip).copied() {
        let end = (frame.ip + 12).min(sub.ops.len());
        for k in (frame.ip + 1)..end {
            if let Op::IndexGet { dst: el_r, target, is_hash: false, .. } = sub.ops[k] {
                if target == arr_r
                    && matches!(
                        sub.ops.get(k + 1).copied(),
                        Some(Op::MakeScalarRef { src, .. } | Op::MakeRef { src, .. }) if src == el_r
                    )
                {
                    return true;
                }
            }
        }
    }
    false
}

#[inline(never)]
fn is_lvalue_tie_ctor(vm: &Vm, callee: Value) -> bool {
    use crate::bytecode::Op;
    let Some(cid) = callee.as_heap() else {
        return false;
    };
    let Some(HeapObj::Closure { func_id, .. }) = vm.heap.get(cid) else {
        return false;
    };
    if *func_id == u32::MAX || (*func_id & 0x8000_0000) != 0 {
        return false;
    }
    vm.subs
        .get(*func_id as usize)
        .is_some_and(|s| s.ops.iter().any(|op| matches!(op, Op::LoadLvalueCtx { .. })))
}

#[inline(never)]
fn builtin_tie(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let Some(target) = resolve_tie_target(vm, args[0], true)? else {
        return Ok(Value::UNDEF);
    };
    match target {
        TieTarget::Scalar(cid) => {
            if vm.is_readonly(cid) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
        }
        TieTarget::Array(aid) => {
            if vm.is_readonly(aid) || vm.is_readonly_match_array(aid) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
        }
        TieTarget::Hash(hid) => {
            let gen = vm.heap.gen_of(hid);
            if vm.is_readonly(hid)
                || hid == vm.capture_hash_id
                || hid == vm.capture_all_hash_id
                || vm.restricted_hashes.contains_key(&(hid, gen))
            {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
        }
        TieTarget::Handle(_) => {}
    }
    let (pkg_sym, pkg_display, from_plain_str) = if let Some(cls) = args[1]
        .as_blessable_or_target(&vm.heap)
        .and_then(|id| vm.heap.blessed(id))
    {
        (cls, vm.interner.resolve(cls).to_owned(), false)
    } else if let Some(HeapObj::Glob(g)) = args[1].as_heap().and_then(|id| vm.heap.get(id)) {
        let gname = vm.interner.resolve(g.name).to_owned();
        let pname = if g.package == SymId::MAIN {
            gname
        } else {
            format!("{}::{}", vm.interner.resolve(g.package), gname)
        };
        let psym = if pname.is_empty() {
            SymId::MAIN
        } else {
            vm.interner.intern(&pname)
        };
        let disp = if pname.is_empty() { "main".to_owned() } else { pname };
        (psym, disp, false)
    } else if !args[1].is_defined(&vm.heap) {
        (SymId::MAIN, "main".to_owned(), false)
    } else if args[1].as_ref_target(&vm.heap).is_some() {
        let s = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
        let sym = vm.interner.intern(&s);
        (sym, s, false)
    } else {
        let pkg_name = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
        if pkg_name.is_empty() {
            (SymId::MAIN, "main".to_owned(), false)
        } else {
            let sym = vm.interner.intern(&pkg_name);
            (sym, pkg_name, true)
        }
    };
    let method_sym = match target {
        TieTarget::Scalar(_) => SymId::TIE_SCALAR,
        TieTarget::Array(_) => SymId::TIE_ARRAY,
        TieTarget::Hash(_) => SymId::TIE_HASH,
        TieTarget::Handle(_) => SymId::TIE_HANDLE,
    };
    let mut margs = Vec::with_capacity(args.len() - 1);
    vm.heap.retain(args[1]);
    margs.push(args[1]);
    for &a in &args[2..] {
        vm.heap.retain(a);
        margs.push(a);
    }
    let mro = vm.linear_isa(pkg_sym);
    let code_opt = mro
        .iter()
        .find_map(|&c| vm.find_sub_in_pkg(c, method_sym))
        .or_else(|| vm.find_sub_in_pkg(SymId::UNIVERSAL, method_sym));
    let (obj, called_lvalue) = if let Some(code) = code_opt {
        let lv = is_lvalue_tie_ctor(vm, code);
        let prev_lv = vm.next_call_lvalue;
        vm.next_call_lvalue = lv;
        let res = vm.call_value(code, margs, Context::Scalar);
        vm.next_call_lvalue = prev_lv;
        (res?, lv)
    } else if let Some((owner_pkg, al)) = mro
        .iter()
        .find_map(|&c| vm.find_sub_in_pkg(c, SymId::AUTOLOAD).map(|cv| (c, cv)))
        .or_else(|| {
            vm.find_sub_in_pkg(SymId::UNIVERSAL, SymId::AUTOLOAD)
                .map(|cv| (SymId::UNIVERSAL, cv))
        })
    {
        let full = format!(
            "{}::{}",
            vm.interner.resolve(pkg_sym),
            vm.interner.resolve(method_sym)
        );
        let sv = vm.heap.alloc_str(full);
        let set_res = vm.set_global_scalar_checked(owner_pkg, SymId::AUTOLOAD, sv);
        vm.heap.release(sv);
        if let Err(e) = set_res {
            for a in margs {
                vm.heap.release(a);
            }
            return Err(e);
        }
        let lv = is_lvalue_tie_ctor(vm, al);
        let prev_lv = vm.next_call_lvalue;
        vm.next_call_lvalue = lv;
        let res = vm.call_value(al, margs, Context::Scalar);
        vm.next_call_lvalue = prev_lv;
        (res?, lv)
    } else {
        for a in margs {
            vm.heap.release(a);
        }
        let mname = vm.interner.resolve(method_sym).to_owned();
        let stash_exists = pkg_sym == SymId::MAIN
            || vm.stashes.keys().any(|&(p, _)| p == pkg_sym);
        let msg = if from_plain_str && !stash_exists {
            format!(
                "Can't locate object method \"{}\" via package \"{}\" (perhaps you forgot to load \"{}\"?) at {} line {}.\n",
                mname,
                pkg_display,
                pkg_display,
                vm.current_file(),
                vm.current_line()
            )
        } else {
            format!(
                "Can't locate object method \"{}\" via package \"{}\" at {} line {}.\n",
                mname,
                pkg_display,
                vm.current_file(),
                vm.current_line()
            )
        };
        return Err(msg);
    };
    let obj = if called_lvalue {
        if let Some(tid) = obj.as_heap().and_then(|id| match vm.heap.get(id) {
            Some(HeapObj::Ref(tid))
                if vm.heap.blessed(id).is_none()
                    && matches!(vm.heap.get(*tid), Some(HeapObj::ScalarCell(_))) =>
            {
                Some(*tid)
            }
            Some(HeapObj::LvalueElem { container, key, is_hash: false })
                if key.is_undef()
                    && matches!(vm.heap.get(*container), Some(HeapObj::ScalarCell(_))) =>
            {
                Some(*container)
            }
            _ => None,
        }) {
            vm.heap.retain_id(tid);
            vm.heap.release(obj);
            Value::from_heap(tid)
        } else {
            obj
        }
    } else {
        obj
    };
    let obj_eff = obj.deref_cell(&vm.heap);
    if matches!(
        target,
        TieTarget::Array(id) | TieTarget::Hash(id)
            if obj_eff.as_blessable_or_target(&vm.heap) == Some(id)
    ) {
        vm.heap.release(obj);
        return Err(vm.err_at("Self-ties of arrays and hashes are not supported"));
    }
    let self_tie_tid = match target {
        TieTarget::Scalar(cid) => {
            if obj_eff.as_blessable_or_target(&vm.heap) == Some(cid) {
                Some(cid)
            } else {
                None
            }
        }
        TieTarget::Handle(io_id) => obj_eff.as_blessable_or_target(&vm.heap).filter(|&tid| {
            tid == io_id
                || matches!(vm.heap.get(tid), Some(HeapObj::Glob(g)) if g.io == Some(io_id))
        }),
        _ => None,
    };
    let stored = if let Some(stid) = self_tie_tid {
        let weak_v = vm.heap.alloc_weak_ref(stid);
        let cid = vm.heap.alloc_cell(weak_v);
        vm.heap.release(weak_v);
        Value::from_heap(cid)
    } else if obj
        .as_heap()
        .is_some_and(|id| matches!(vm.heap.get(id), Some(HeapObj::ScalarCell(_))))
    {
        obj
    } else {
        let cid = vm.heap.alloc_cell(obj);
        vm.heap.release(obj);
        Value::from_heap(cid)
    };
    match target {
        TieTarget::Scalar(cid) => vm.set_tied_scalar(cid, stored),
        TieTarget::Array(aid) => {
            vm.heap.retain(stored);
            if let Some(old) = vm.tied_arrays.insert_live(aid, stored, &vm.heap) {
                vm.heap.release(old);
            }
        }
        TieTarget::Hash(hid) => {
            vm.heap.retain(stored);
            if let Some(old) = vm.tied_hashes.insert_live(hid, stored, &vm.heap) {
                vm.heap.release(old);
            }
        }
        TieTarget::Handle(io_id) => {
            vm.heap.retain(stored);
            if let Some(old) = vm.tied_handles.insert(io_id, stored) {
                vm.heap.release(old);
            }
        }
    }
    if self_tie_tid.is_some() {
        if is_builtin_ref_context(vm) {
            vm.heap.release(obj);
            Ok(stored)
        } else {
            vm.heap.release(stored);
            Ok(obj)
        }
    } else if is_builtin_ref_context(vm) {
        Ok(stored)
    } else {
        let ret = stored.deref_cell(&vm.heap);
        vm.heap.retain(ret);
        vm.heap.release(stored);
        Ok(ret)
    }
}

#[inline(never)]
fn builtin_untie(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(target) = resolve_tie_target(vm, v, false)? else {
        return Ok(Value::UNDEF);
    };
    let untie_sym = vm.interner.intern("UNTIE");
    let old_opt = match target {
        TieTarget::Scalar(cid) => {
            if let Some(obj) = vm.get_tied_scalar(cid) {
                if crate::stdlib::is_internal_shared_proxy(vm, obj) {
                    return Ok(Value::UNDEF);
                }
                if vm
                    .rare_state
                    .as_deref()
                    .is_some_and(|r| r.active_tied_fetch_cids.contains(&cid))
                {
                    vm.remove_tied_scalar(cid);
                    return Ok(Value::ONE);
                }
                vm.heap.retain(obj);
                let inner_refs = count_tied_inner_refs(vm, obj).saturating_sub(1);
                let cnt_val = Value::from_i48_unchecked(inner_refs as i64);
                let untie_res = call_tied_method_opt(vm, obj, untie_sym, &[cnt_val], Context::Void);
                vm.remove_tied_scalar(cid);
                vm.heap.release(obj);
                if let Some(res) = untie_res {
                    let r = res?;
                    vm.heap.release(r);
                }
                if inner_refs > 0 {
                    warn_untie_inner_refs(vm, inner_refs);
                }
            }
            return Ok(Value::ONE);
        }
        TieTarget::Array(aid) => {
            if vm
                .tied_arrays
                .get_live(aid, &vm.heap)
                .is_some_and(|o| crate::stdlib::is_internal_shared_proxy(vm, o))
            {
                return Ok(Value::UNDEF);
            }
            vm.tied_arrays.remove_live(aid)
        }
        TieTarget::Hash(hid) => {
            if vm
                .tied_hashes
                .get_live(hid, &vm.heap)
                .is_some_and(|o| crate::stdlib::is_internal_shared_proxy(vm, o))
            {
                return Ok(Value::UNDEF);
            }
            if !vm.each_iters.is_empty() {
                vm.each_iters.remove(&hid.0);
                vm.ext_state_mut::<HashMap<u32, HashSet<String>>>(EXT_EACH_HASH_KEYS)
                    .remove(&hid.0);
                vm.ext_state_mut::<HashMap<u32, String>>(EXT_TIED_EACH_LAST_KEY)
                    .remove(&hid.0);
            }
            vm.tied_hashes.remove_live(hid)
        }
        TieTarget::Handle(io_id) => vm.tied_handles.remove(&io_id),
    };
    if let Some(old) = old_opt {
        let inner_refs = count_tied_inner_refs(vm, old);
        let cnt_val = Value::from_i48_unchecked(inner_refs as i64);
        let untie_res = call_tied_method_opt(vm, old, untie_sym, &[cnt_val], Context::Void);
        vm.heap.release(old);
        if let Some(res) = untie_res {
            let r = res?;
            vm.heap.release(r);
        }
        if inner_refs > 0 {
            warn_untie_inner_refs(vm, inner_refs);
        }
    }
    Ok(Value::ONE)
}

#[inline(never)]
fn builtin_tied(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(target) = resolve_tie_target(vm, v, false)? else {
        return Ok(Value::UNDEF);
    };
    let obj_opt = match target {
        TieTarget::Scalar(cid) => {
            if vm
                .rare_state
                .as_deref()
                .is_some_and(|r| r.active_tied_fetch_cids.contains(&cid))
            {
                None
            } else {
                vm.get_tied_scalar(cid)
            }
        }
        TieTarget::Array(aid) => vm.tied_arrays.get_live(aid, &vm.heap),
        TieTarget::Hash(hid) => {
            if let Some(o) = vm.tied_hashes.get_live(hid, &vm.heap) {
                Some(o)
            } else if vm.is_named_capture_hash(hid) {
                let _ = crate::stdlib::require_module(vm, "Tie::Hash::NamedCapture");
                let is_all = vm.get_global_hash_opt(SymId::MAIN, SymId::MINUS) == Some(hid);
                let mut h = crate::gc::PerlHash::new();
                h.insert("all".to_owned(), Value::from_bool(is_all));
                let obj_id = vm.heap.alloc_hash_from(h);
                let pkg_sym = vm.interner.intern("Tie::Hash::NamedCapture");
                vm.heap.set_blessed(obj_id, Some(pkg_sym));
                let rv = vm.heap.alloc_ref(obj_id);
                vm.heap.release_id(obj_id);
                return Ok(rv);
            } else {
                None
            }
        }
        TieTarget::Handle(io_id) => vm.tied_handles.get(&io_id).copied(),
    };
    if let Some(obj) = obj_opt {
        if crate::stdlib::is_internal_shared_proxy(vm, obj) {
            return Ok(Value::UNDEF);
        }
        if is_builtin_ref_context(vm) {
            vm.heap.retain(obj);
            return Ok(obj);
        }
        let eff = obj.deref_cell(&vm.heap);
        if is_builtin_bool_context(vm, true) && (vm.overloads.is_empty() || !vm.is_overloaded(eff)) {
            return Ok(if eff.is_truthy(&vm.heap) { Value::ONE } else { Value::FALSE });
        }
        vm.heap.retain(eff);
        Ok(eff)
    } else {
        Ok(Value::UNDEF)
    }
}

#[inline(never)]
fn builtin_fork(vm: &mut Vm) -> VmResult<Value> {
    if vm.capture_stdout.is_some() {
        set_os_errno(vm, 38);
        return Ok(Value::UNDEF);
    }
    vm.heap.flush_all_io();
    match vm.sysops.fork() {
        Ok(0) => {
            vm.is_forked_child = true;
            let pid = Value::from_i48_unchecked(crate::platform::process_id());
            vm.set_global_scalar(SymId::MAIN, SymId::PID, pid);
            Ok(Value::ZERO)
        }
        Ok(pid) => Ok(Value::from_i64(pid as i64, &mut vm.heap)),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::UNDEF)
        }
    }
}

#[inline(never)]
fn builtin_wait(vm: &mut Vm) -> VmResult<Value> {
    loop {
        match vm.sysops.waitpid(-1, 0) {
            Ok((pid, status)) => {
                vm.set_global_scalar(SymId::MAIN, SymId::CHILD_ERR, Value::from_i48_unchecked(status as i64));
                return Ok(Value::from_i64(pid as i64, &mut vm.heap));
            }
            Err(e) if e.errno() == 4 => {
                if vm.has_sig_handlers && vm.sysops.has_pending_signals() {
                    vm.dispatch_pending_signals()?;
                }
            }
            Err(e) => {
                set_os_errno(vm, e.errno());
                return Ok(Value::from_i48_unchecked(-1));
            }
        }
    }
}

#[inline(never)]
fn builtin_waitpid(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let pid = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(-1);
    let flags = args.get(1).map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
    loop {
        match vm.sysops.waitpid(pid, flags) {
            Ok((reaped, status)) => {
                if reaped > 0 {
                    vm.set_global_scalar(
                        SymId::MAIN,
                        SymId::CHILD_ERR,
                        Value::from_i48_unchecked(status as i64),
                    );
                }
                return Ok(Value::from_i64(reaped as i64, &mut vm.heap));
            }
            Err(e) if e.errno() == 4 => {
                if vm.has_sig_handlers && vm.sysops.has_pending_signals() {
                    vm.dispatch_pending_signals()?;
                }
            }
            Err(e) => {
                set_os_errno(vm, e.errno());
                return Ok(Value::from_i48_unchecked(-1));
            }
        }
    }
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
#[inline(never)]
fn builtin_pipe(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    for &a in &args[..2] {
        validate_pipe_fh_arg(vm, a)?;
    }
    match vm.sysops.pipe() {
        Ok((rfd, wfd)) => {
            let f_sym = vm.interner.intern("^F");
            let max_fd = vm
                .get_global_scalar(SymId::MAIN, f_sym)
                .to_i64(&vm.heap) as i32;
            let _ = vm.sysops.set_cloexec(rfd, rfd > max_fd);
            let _ = vm.sysops.set_cloexec(wfd, wfd > max_fd);
            let r_id = vm.heap.alloc_io(IoObj::from_raw_fd(rfd, true, false));
            let w_id = vm.heap.alloc_io(IoObj::from_raw_fd(wfd, false, true));
            let res0 = store_fh_arg_at(vm, args[0], r_id, 0);
            let res1 = if res0.is_ok() {
                store_fh_arg_at(vm, args[1], w_id, 1)
            } else {
                Ok(())
            };
            vm.heap.release_id(r_id);
            vm.heap.release_id(w_id);
            res0?;
            res1?;
            Ok(Value::ONE)
        }
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::UNDEF)
        }
    }
}

#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
#[inline(never)]
fn builtin_pipe(vm: &mut Vm, _args: &[Value]) -> VmResult<Value> {
    set_os_errno(vm, 38);
    Ok(Value::UNDEF)
}

#[inline(never)]
fn builtin_kill(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if vm.taint_mode != 0 {
        if vm.taint_latch {
            vm.taint_latch = false;
            vm.check_taint_op("dependency in kill")?;
        }
        check_taint_args(vm, args, "dependency in kill")?;
    }
    if args.is_empty() {
        return Ok(Value::ZERO);
    }
    let sig_v = args[0];
    let (sig_num, pgrp) = if let Some(n) = sig_v.as_exact_int(&vm.heap) {
        if n < 0 {
            ((-n) as i32, true)
        } else {
            (n as i32, false)
        }
    } else {
        let (s, st) = arg_to_pathname_tainted(vm, sig_v)?;
        if vm.taint_mode != 0 && st {
            vm.check_taint_op("dependency in kill")?;
        }
        let trimmed = s.trim();
        let (name_part, neg) = if let Some(r) = trimmed.strip_prefix('-') {
            (r, true)
        } else {
            (trimmed, false)
        };
        let Some(num) = crate::platform::sig_name_to_num(name_part) else {
            return Err(format!("Unrecognized signal name \"{}\"", s));
        };
        (num, neg)
    };
    let mut sent = 0i64;
    for &pv in &args[1..] {
        let raw_pid = if !vm.overloads.is_empty() && vm.is_overloaded(pv) {
            let (f, pt) = arg_to_f64_tainted(vm, pv)?;
            if vm.taint_mode != 0 && pt {
                vm.check_taint_op("dependency in kill")?;
            }
            f as i64 as i32
        } else {
            if !pv.looks_like_number(&vm.heap) {
                return Err(vm.err_at("Can't kill a non-numeric process ID"));
            }
            pv.to_i64(&vm.heap) as i32
        };
        let target_pid = if pgrp && raw_pid > 0 { -raw_pid } else { raw_pid };
        match vm.sysops.kill(target_pid, sig_num) {
            Ok(()) => sent += 1,
            Err(e) => set_os_errno(vm, e.errno()),
        }
    }
    Ok(Value::from_i48_unchecked(sent))
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
#[inline(never)]
fn builtin_sysopen(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 3 {
        return Ok(Value::UNDEF);
    }
    let (path, path_t) = arg_to_pathname_tainted(vm, args[1])?;
    let (flags_f, flags_t) = arg_to_f64_tainted(vm, args[2])?;
    let flags = if !vm.overloads.is_empty() && vm.is_overloaded(args[2]) {
        flags_f as i64 as i32
    } else {
        args[2].to_i64(&vm.heap) as i32
    };
    let (mode, mode_t) = if let Some(&mv) = args.get(3) {
        let (f, t) = arg_to_f64_tainted(vm, mv)?;
        let n = if !vm.overloads.is_empty() && vm.is_overloaded(mv) {
            f as i64 as u32
        } else {
            mv.to_i64(&vm.heap) as u32
        };
        (n, t)
    } else {
        (0o666, false)
    };
    if vm.taint_mode != 0 {
        let write_mask = crate::platform::O_WRONLY
            | crate::platform::O_RDWR
            | crate::platform::O_APPEND
            | crate::platform::O_CREAT
            | crate::platform::O_TRUNC;
        if (flags & write_mask) != 0 {
            check_taint_args(vm, &args[1..], "dependency in sysopen")?;
            if path_t || flags_t || mode_t {
                vm.check_taint_op("dependency in sysopen")?;
            }
        }
    }
    match vm.sysops.open_fd(Path::new(&path), flags, mode) {
        Ok(fd) => {
            let acc = flags & 3;
            let readable = acc == crate::platform::O_RDONLY || acc == crate::platform::O_RDWR;
            let writable = acc == crate::platform::O_WRONLY || acc == crate::platform::O_RDWR;
            let mut io = IoObj::from_raw_fd(fd, readable, writable);
            io.name = path;
            let io_id = vm.heap.alloc_io(io);
            let res = store_fh_arg(vm, args[0], io_id);
            vm.heap.release_id(io_id);
            res?;
            Ok(Value::ONE)
        }
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::UNDEF)
        }
    }
}

#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
#[inline(never)]
fn builtin_sysopen(vm: &mut Vm, _args: &[Value]) -> VmResult<Value> {
    set_os_errno(vm, 38);
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn resolve_syswrite_offset(vm: &Vm, raw_len: usize, req_off: Option<i64>) -> VmResult<usize> {
    match req_off {
        None => Ok(0),
        Some(o) if o < 0 => {
            let pos = raw_len as i64 + o;
            if pos < 0 {
                Err(vm.err_at("Offset outside string"))
            } else {
                Ok(pos as usize)
            }
        }
        Some(o) => {
            let ou = o as usize;
            if ou > raw_len {
                Err(vm.err_at("Offset outside string"))
            } else {
                Ok(ou)
            }
        }
    }
}

#[inline(never)]
fn builtin_sysread(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 3 {
        return Ok(Value::UNDEF);
    }
    if let Some(io_id) = resolve_io_id_ext(vm, args[0]) {
        if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
            let read_sym = vm.interner.intern("READ");
            return match call_tied_method_opt(vm, tie_obj, read_sym, &args[1..], Context::Scalar) {
                Some(res) => res,
                None => Ok(Value::UNDEF),
            };
        }
        if matches!(vm.heap.get(io_id), Some(HeapObj::Io(io)) if io.utf8_layer) {
            return Err(vm.err_at("sysread() isn't allowed on :utf8 handles"));
        }
    }
    let raw_len = args[2].to_i64(&vm.heap);
    if raw_len < 0 {
        return Err(vm.err_at("Negative length"));
    }
    let len = raw_len as usize;
    vm.check_str_budget(len)?;
    let pre_offset: Option<(Vec<u8>, usize)> = if args.len() >= 4 {
        let off = args[3].to_i64(&vm.heap);
        let (cur_val, cur_owned) = read_lvalue_arg_maybe_tied(vm, args[1])?;
        let cur = if !vm.overloads.is_empty() && vm.is_overloaded(cur_val) {
            vm.overload_to_perl_string(cur_val)?
        } else {
            cur_val.to_perl_string(&vm.heap, &vm.interner).into_owned()
        };
        if cur_owned {
            vm.heap.release(cur_val);
        }
        let cur_bytes = perl_str_to_raw_bytes(&cur, false);
        let start = if off < 0 {
            let s = cur_bytes.len() as i64 + off;
            if s < 0 {
                return Err(vm.err_at("Offset outside string"));
            }
            s as usize
        } else {
            off as usize
        };
        vm.check_str_budget(start.saturating_add(len))?;
        Some((cur_bytes, start))
    } else {
        None
    };
    let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
        set_os_errno(vm, 9);
        return Ok(Value::UNDEF);
    };
    if len > 0 {
        let scratch_grow = len.saturating_sub(vm.sysread_buf.capacity());
        if let Some((_raw_len, dec_len)) = vm
            .heap
            .get(io_id)
            .and_then(|o| match o {
                HeapObj::Io(io) => io.in_memory_peek_read_cost(Some(len), false, None),
                _ => None,
            })
        {
            vm.check_str_budget(dec_len)?;
            vm.check_heap_budget_add(scratch_grow.saturating_add(dec_len))?;
        } else if scratch_grow > 0 {
            vm.check_heap_budget_add(scratch_grow)?;
        }
    }
    let mut scratch = std::mem::take(&mut vm.sysread_buf);
    if scratch.len() < len {
        let add = len - scratch.len();
        if scratch.try_reserve(add).is_err() {
            if scratch.capacity() <= 65536 {
                vm.sysread_buf = scratch;
            }
            return Err("Out of memory during sysread\n".to_owned());
        }
        scratch.extend(std::iter::repeat(0u8).take(add));
    }
    let sysops = std::sync::Arc::clone(&vm.sysops);
    let n = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
        match io.sysread_into_buf_with(&mut scratch[..len], &SysOpsIoHost(sysops.as_ref())) {
            Ok(n) => n,
            Err(e) => {
                if scratch.capacity() <= 65536 {
                    vm.sysread_buf = scratch;
                }
                let errno = e.raw_os_error().unwrap_or_else(crate::platform::os_last_errno);
                set_os_errno(vm, errno);
                return Ok(Value::UNDEF);
            }
        }
    } else {
        if scratch.capacity() <= 65536 {
            vm.sysread_buf = scratch;
        }
        return Ok(Value::UNDEF);
    };
    let s = if let Some((mut cur_bytes, start)) = pre_offset {
        if start > cur_bytes.len() {
            let pad = start - cur_bytes.len();
            if cur_bytes.try_reserve(pad.saturating_add(n)).is_err() {
                if scratch.capacity() <= 65536 {
                    vm.sysread_buf = scratch;
                }
                return Err("Out of memory during sysread\n".to_owned());
            }
            cur_bytes.extend(std::iter::repeat(0u8).take(pad));
        }
        cur_bytes.truncate(start);
        cur_bytes.extend_from_slice(&scratch[..n]);
        let dec_len = cur_bytes
            .len()
            .saturating_add(cur_bytes.iter().filter(|&&b| b >= 0x80).count());
        if let Err(e) = vm
            .check_str_budget(dec_len)
            .and_then(|()| vm.check_heap_budget_add(dec_len))
        {
            if scratch.capacity() <= 65536 {
                vm.sysread_buf = scratch;
            }
            return Err(e);
        }
        vm.heap.alloc_str(raw_bytes_to_perl_str(&cur_bytes))
    } else if scratch[..n].is_ascii() {
        if let Err(e) = vm
            .check_str_budget(n)
            .and_then(|()| vm.check_heap_budget_add(n))
        {
            if scratch.capacity() <= 65536 {
                vm.sysread_buf = scratch;
            }
            return Err(e);
        }
        // SAFETY: All `n` bytes are ASCII (valid UTF-8); allocate exact `n` bytes directly.
        let st = unsafe { std::str::from_utf8_unchecked(&scratch[..n]) };
        vm.heap.alloc_str_val(st)
    } else {
        let dec_len = n.saturating_add(scratch[..n].iter().filter(|&&b| b >= 0x80).count());
        if let Err(e) = vm
            .check_str_budget(dec_len)
            .and_then(|()| vm.check_heap_budget_add(dec_len))
        {
            if scratch.capacity() <= 65536 {
                vm.sysread_buf = scratch;
            }
            return Err(e);
        }
        vm.heap.alloc_str(raw_bytes_to_perl_str(&scratch[..n]))
    };
    if scratch.capacity() <= 65536 {
        vm.sysread_buf = scratch;
    }
    let s = taint_fresh_str(vm, s);
    let store_res = store_lvalue_arg_maybe_tied(vm, args[1], s);
    vm.heap.release(s);
    store_res?;
    Ok(Value::from_i64(n as i64, &mut vm.heap))
}

#[inline(never)]
fn builtin_syswrite(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
        set_os_errno(vm, 9);
        return Ok(Value::UNDEF);
    };
    if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
        return call_tied_syswrite(vm, tie_obj, args);
    }
    if matches!(vm.heap.get(io_id), Some(HeapObj::Io(io)) if io.utf8_layer) {
        return Err(vm.err_at("syswrite() isn't allowed on :utf8 handles"));
    }
    let (mut sv, mut sv_owned) = read_lvalue_arg_maybe_tied(vm, args[1])?;
    if !vm.overloads.is_empty() && vm.is_overloaded(sv) {
        if let Some(res) = vm.call_unary_overload(sv, "\"\"") {
            let rv = match res {
                Ok(v) => v,
                Err(e) => {
                    if sv_owned {
                        vm.heap.release(sv);
                    }
                    return Err(e);
                }
            };
            if sv_owned {
                vm.heap.release(sv);
            }
            sv = rv;
            sv_owned = true;
        }
    }
    let req_off = args.get(3).map(|ov| ov.to_i64(&vm.heap));
    let req_len = if let Some(lv) = args.get(2).filter(|v| v.is_defined(&vm.heap)) {
        let raw_len = lv.to_i64(&vm.heap);
        if raw_len < 0 {
            if sv_owned {
                vm.heap.release(sv);
            }
            return Err(vm.err_at("Negative length"));
        }
        Some(raw_len as usize)
    } else {
        None
    };

    let io_is_utf8 = matches!(vm.heap.get(io_id), Some(HeapObj::Io(io)) if io.utf8_layer);

    // Zero-copy, zero-allocation fast path for Unix FD-backed I/O (TcpStream, UnixStream, File, RawFd):
    // check `is_ascii()` FIRST (skipping expensive TLS + char-by-char `is_utf8_flagged` scan!).
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    {
        let fd_writable = match vm.heap.get(io_id) {
            Some(HeapObj::Io(io)) => match &io.inner {
                crate::gc::IoInner::TcpStream(_)
                | crate::gc::IoInner::UnixStream(_)
                | crate::gc::IoInner::File(_)
                | crate::gc::IoInner::RawFd { writable: true, .. } => io.fileno(),
                _ => None,
            },
            _ => None,
        };
        if let Some(fd) = fd_writable {
            if let Some(sid) = sv.as_heap() {
                if let Some(enc_state) = vm.heap.str_encoding_state(sid) {
                    // State 1 (pure ASCII), State 2 (wide UTF-8 > 0xFF), or :utf8 layer with UTF-8 flag:
                    // raw wire bytes ARE `s.as_bytes()` — zero copy, zero allocation!
                    // Note: `utf8::upgrade` may set `ascii_state = 2` on a Latin-1 string (all chars <= 0xFF),
                    // so on non-:utf8 (:raw) handles verify a true wide byte (>= 0xC4) before taking `direct`.
                    let has_wide = enc_state == 2
                        && matches!(vm.heap.get(sid), Some(HeapObj::Str(s)) if s.as_bytes().iter().any(|&b| b >= 0xC4));
                    let direct = enc_state == 1
                        || has_wide
                        || (io_is_utf8 && (enc_state == 2 || crate::stdlib::is_utf8_flagged(vm, sv)));
                    if direct {
                        if let Some(HeapObj::Str(s)) = vm.heap.get(sid) {
                            let raw = s.as_bytes();
                            let offset = if req_off.is_none() || req_off == Some(0) {
                                0
                            } else {
                                match resolve_syswrite_offset(vm, raw.len(), req_off) {
                                    Ok(o) => o,
                                    Err(e) => {
                                        if sv_owned {
                                            vm.heap.release(sv);
                                        }
                                        return Err(e);
                                    }
                                }
                            };
                            let avail = &raw[offset..];
                            let slice = match req_len {
                                Some(len) => &avail[..avail.len().min(len)],
                                None => avail,
                            };
                            let wres = vm.sysops.write_fd(fd, slice);
                            if sv_owned {
                                vm.heap.release(sv);
                            }
                            return match wres {
                                Ok(n) => Ok(Value::from_i64(n as i64, &mut vm.heap)),
                                Err(e) => {
                                    set_os_errno(vm, e.errno());
                                    Ok(Value::UNDEF)
                                }
                            };
                        }
                    } else if enc_state == 3 || enc_state == 4 {
                        // State 3/4 (Latin-1 high bytes): 4-slot per-VM cache keyed by (sid, gen).
                        let gen = vm.heap.slot_gen(sid);
                        let mut mark_cached = false;
                        let mut cache = std::mem::take(&mut vm.latin1_syswrite_cache);
                        let res: Option<VmResult<Result<usize, i32>>> = if let Some(HeapObj::Str(s)) = vm.heap.get(sid) {
                            let src_bytes = s.as_bytes();
                            let hit_idx = if enc_state == 4 {
                                cache.iter().position(|(c_sid, c_gen, _)| *c_sid == sid.0 && *c_gen == gen)
                            } else {
                                None
                            };
                            let idx = if let Some(hi) = hit_idx {
                                hi
                            } else {
                                let mut vec = if cache.len() >= 4 {
                                    cache.remove(0).2
                                } else {
                                    Vec::new()
                                };
                                latin1_utf8_into_raw(src_bytes, &mut vec);
                                cache.push((sid.0, gen, vec));
                                mark_cached = true;
                                cache.len() - 1
                            };
                            let raw = cache[idx].2.as_slice();
                            let offset = if req_off.is_none() || req_off == Some(0) {
                                0
                            } else {
                                match resolve_syswrite_offset(vm, raw.len(), req_off) {
                                    Ok(o) => o,
                                    Err(e) => {
                                        vm.latin1_syswrite_cache = cache;
                                        if sv_owned {
                                            vm.heap.release(sv);
                                        }
                                        return Err(e);
                                    }
                                }
                            };
                            let avail = &raw[offset..];
                            let slice = match req_len {
                                Some(len) => &avail[..avail.len().min(len)],
                                None => avail,
                            };
                            Some(Ok(vm.sysops.write_fd(fd, slice).map_err(|e| e.errno())))
                        } else {
                            None
                        };
                        vm.latin1_syswrite_cache = cache;
                        if mark_cached {
                            vm.heap.mark_str_latin1_cached(sid);
                        }
                        if let Some(wr) = res {
                            if sv_owned {
                                vm.heap.release(sv);
                            }
                            return match wr? {
                                Ok(n) => Ok(Value::from_i64(n as i64, &mut vm.heap)),
                                Err(errno) => {
                                    set_os_errno(vm, errno);
                                    Ok(Value::UNDEF)
                                }
                            };
                        }
                    }
                }
            }
        }
    }

    let is_u = crate::stdlib::is_utf8_flagged(vm, sv);
    let s = sv.to_perl_string(&vm.heap, &vm.interner).into_owned();
    if sv_owned {
        vm.heap.release(sv);
    }
    let use_utf8_bytes = if io_is_utf8 {
        is_u || s.chars().any(|c| (c as u32) > 0xFF)
    } else {
        s.chars().any(|c| (c as u32) > 0xFF)
    };
    let raw = perl_str_to_raw_bytes(&s, use_utf8_bytes);
    let offset = if req_off.is_none() || req_off == Some(0) {
        0
    } else {
        resolve_syswrite_offset(vm, raw.len(), req_off)?
    };
    let avail = &raw[offset..];
    let slice = match req_len {
        Some(len) => &avail[..avail.len().min(len)],
        None => avail,
    };
    let std_kind = match vm.heap.get(io_id) {
        Some(HeapObj::Io(io)) => match io.inner {
            IoInner::Stdout => 1u8,
            IoInner::Stderr => 2u8,
            _ => 0u8,
        },
        _ => 0u8,
    };
    if std_kind == 1 {
        if let Some(ref mut buf) = vm.capture_stdout {
            if let Some(limit) = vm.max_output_bytes {
                if buf.len().saturating_add(slice.len()) > limit {
                    return Err("Output limit exceeded (2 MB)\n".to_owned());
                }
            }
            buf.extend_from_slice(slice);
            return Ok(Value::from_i64(slice.len() as i64, &mut vm.heap));
        }
    }
    if std_kind == 2 && vm.capture_stderr.is_some() {
        vm.write_stderr(slice)?;
        return Ok(Value::from_i64(slice.len() as i64, &mut vm.heap));
    }
    let old_io_bytes = match vm.heap.get(io_id) {
        Some(HeapObj::Io(io)) => io.in_memory_bytes(),
        _ => 0,
    };
    if let Some(HeapObj::Io(io)) = vm.heap.get(io_id) {
        if let IoInner::InMemoryWrite(_, Some(cell_id)) | IoInner::InMemoryRw(_, Some(cell_id)) = io.inner {
            if vm.is_lvalue_slot_readonly(Value::from_heap(cell_id)) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
        }
        if let Some(proj) = io.in_memory_projected_len(slice.len()) {
            vm.check_str_budget(proj)?;
            let is_sparse_seek = match &io.inner {
                IoInner::InMemoryRw(cursor, _) => {
                    let cur_len = cursor.get_ref().len();
                    proj.saturating_sub(cur_len) > slice.len() && proj > 64 * 1024
                }
                _ => false,
            };
            let next_io_cap = if proj > old_io_bytes {
                if is_sparse_seek {
                    proj
                } else {
                    proj.checked_next_power_of_two().unwrap_or(proj)
                }
            } else {
                old_io_bytes
            };
            vm.check_heap_budget_add(next_io_cap.saturating_sub(old_io_bytes))?;
        }
    }
    let sysops = std::sync::Arc::clone(&vm.sysops);
    let mut new_io_bytes = old_io_bytes;
    let res = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
        let r = io.syswrite_with(slice, &SysOpsIoHost(sysops.as_ref()));
        new_io_bytes = io.in_memory_bytes();
        Some(r)
    } else {
        None
    };
    if new_io_bytes != old_io_bytes {
        vm.heap.record_container_delta(old_io_bytes, new_io_bytes);
    }
    match res {
        Some(Ok(n)) => Ok(Value::from_i64(n as i64, &mut vm.heap)),
        Some(Err(e)) => {
            if e.kind() == std::io::ErrorKind::OutOfMemory {
                return Err("Out of memory during string extend\n".to_owned());
            }
            let errno = e.raw_os_error().unwrap_or_else(crate::platform::os_last_errno);
            set_os_errno(vm, errno);
            Ok(Value::UNDEF)
        }
        None => Ok(Value::UNDEF),
    }
}

#[inline(never)]
fn builtin_sysseek(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 3 {
        return Ok(Value::UNDEF);
    }
    let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
        set_os_errno(vm, 9);
        return Ok(Value::UNDEF);
    };
    let pos = args[1].to_i64(&vm.heap);
    let whence = args[2].to_i64(&vm.heap) as i32;
    if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
        match io.sysseek(pos, whence) {
            Ok(0) => {
                let dv = vm.heap.alloc(HeapObj::DualVar(Box::new(crate::gc::DualVarData {
                    num: 0.0,
                    iv: Some(0),
                    str_val: "0 but true".to_owned(),
                })));
                Ok(Value::from_heap(dv))
            }
            Ok(new_pos) => Ok(Value::from_i64(new_pos as i64, &mut vm.heap)),
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or_else(crate::platform::os_last_errno);
                set_os_errno(vm, errno);
                Ok(Value::UNDEF)
            }
        }
    } else {
        Ok(Value::UNDEF)
    }
}

enum SelectBuf {
    Stack([u8; 128], usize),
    Heap(Vec<u8>),
}

impl SelectBuf {
    #[inline(never)]
    fn as_slice(&self) -> &[u8] {
        match self {
            SelectBuf::Stack(arr, len) => &arr[..*len],
            SelectBuf::Heap(v) => v.as_slice(),
        }
    }

    #[inline(never)]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            SelectBuf::Stack(arr, len) => &mut arr[..*len],
            SelectBuf::Heap(v) => v.as_mut_slice(),
        }
    }
}

#[inline(never)]
fn extract_select_buf(vm: &Vm, arg: Value) -> SelectBuf {
    let v = read_scalar_arg(vm, arg);
    if let Some((b, l)) = v.as_small_str() {
        let mut arr = [0u8; 128];
        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
        if s.is_ascii() {
            arr[..l].copy_from_slice(&b[..l]);
            return SelectBuf::Stack(arr, l);
        }
        if s.chars().all(|c| (c as u32) <= 0xFF) {
            let mut n = 0usize;
            for c in s.chars() {
                if n < arr.len() {
                    arr[n] = c as u8;
                    n += 1;
                }
            }
            return SelectBuf::Stack(arr, n);
        }
        arr[..l].copy_from_slice(&b[..l]);
        return SelectBuf::Stack(arr, l);
    }
    if let Some(sid) = v.as_heap() {
        if let Some(HeapObj::Str(s)) = vm.heap.get(sid) {
            if s.is_ascii() && s.len() <= 128 {
                let mut arr = [0u8; 128];
                arr[..s.len()].copy_from_slice(s.as_bytes());
                return SelectBuf::Stack(arr, s.len());
            }
            if !s.is_ascii() && s.len() <= 256 && s.chars().all(|c| (c as u32) <= 0xFF) {
                let mut arr = [0u8; 128];
                let mut n = 0usize;
                let mut fits = true;
                for c in s.chars() {
                    if n >= arr.len() {
                        fits = false;
                        break;
                    }
                    arr[n] = c as u8;
                    n += 1;
                }
                if fits {
                    return SelectBuf::Stack(arr, n);
                }
            }
        }
    }
    let s = v.to_perl_string(&vm.heap, &vm.interner);
    SelectBuf::Heap(perl_str_to_raw_bytes(&s, false))
}

#[inline(never)]
fn extract_select_buf_maybe_tied(vm: &mut Vm, arg: Value) -> VmResult<Option<SelectBuf>> {
    let (v, owned) = read_lvalue_arg_maybe_tied(vm, arg)?;
    if !v.is_defined(&vm.heap) {
        if owned {
            vm.heap.release(v);
        }
        return Ok(None);
    }
    let buf = extract_select_buf(vm, v);
    if owned {
        vm.heap.release(v);
    }
    Ok(Some(buf))
}

#[inline(never)]
fn builtin_select4(vm: &mut Vm, args: &[Value], ctx: Context) -> VmResult<Value> {
    let check_select_writable = |vm: &Vm, arg: Value, buf: &SelectBuf| -> VmResult<()> {
        if buf.as_slice().is_empty() {
            return Ok(());
        }
        let is_writable = match arg.as_heap() {
            Some(id) if !vm.is_readonly(id) => {
                matches!(vm.heap.get(id), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. }))
            }
            _ => false,
        };
        if !is_writable {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        Ok(())
    };
    let mut r_vec = if let Some(&a0) = args.first() {
        let opt = extract_select_buf_maybe_tied(vm, a0)?;
        if let Some(ref b) = opt {
            check_select_writable(vm, a0, b)?;
        }
        opt
    } else {
        None
    };
    let mut w_vec = if let Some(&a1) = args.get(1) {
        let opt = extract_select_buf_maybe_tied(vm, a1)?;
        if let Some(ref b) = opt {
            check_select_writable(vm, a1, b)?;
        }
        opt
    } else {
        None
    };
    let mut e_vec = if let Some(&a2) = args.get(2) {
        let opt = extract_select_buf_maybe_tied(vm, a2)?;
        if let Some(ref b) = opt {
            check_select_writable(vm, a2, b)?;
        }
        opt
    } else {
        None
    };
    let max_fd = |v: &Option<SelectBuf>| -> i32 {
        let Some(buf) = v else { return 0; };
        let mut nfds = 0i32;
        for (idx, &b) in buf.as_slice().iter().enumerate() {
            if b != 0 {
                let highest = 7 - b.leading_zeros() as usize;
                nfds = nfds.max((idx * 8 + highest + 1) as i32);
            }
        }
        nfds
    };
    let nfds = max_fd(&r_vec).max(max_fd(&w_vec)).max(max_fd(&e_vec));
    let timeout_us = if let Some(&a3) = args.get(3) {
        let (tv, owned) = read_lvalue_arg_maybe_tied(vm, a3)?;
        let out = if tv.is_defined(&vm.heap) {
            let secs = tv.to_f64(&vm.heap).max(0.0);
            Some((secs * 1_000_000.0).round() as u64)
        } else {
            None
        };
        if owned {
            vm.heap.release(tv);
        }
        out
    } else {
        None
    };

    match vm.sysops.select_fds(
        nfds,
        r_vec.as_mut().map(|b| b.as_mut_slice()),
        w_vec.as_mut().map(|b| b.as_mut_slice()),
        e_vec.as_mut().map(|b| b.as_mut_slice()),
        timeout_us,
    ) {
        Ok(nready) => {
            let encode_select_val = |heap: &mut crate::gc::Heap, bytes: &[u8]| -> Value {
                if bytes.is_ascii() {
                    return heap.alloc_str_val(unsafe { std::str::from_utf8_unchecked(bytes) });
                }
                if bytes.len() <= 3 {
                    // Up to 3 Latin-1 bytes encode to at most 6 UTF-8 bytes -> fits in NaN-boxed SmallStr!
                    let mut tmp = [0u8; 6];
                    let mut n = 0usize;
                    for &b in bytes {
                        if b < 0x80 {
                            tmp[n] = b;
                            n += 1;
                        } else {
                            tmp[n] = 0xC0 | (b >> 6);
                            tmp[n + 1] = 0x80 | (b & 0x3F);
                            n += 2;
                        }
                    }
                    if let Some(ss) = Value::from_small_str(unsafe { std::str::from_utf8_unchecked(&tmp[..n]) }) {
                        return ss;
                    }
                }
                heap.alloc_str(raw_bytes_to_perl_str(bytes))
            };
            if let Some(buf) = r_vec {
                if !buf.as_slice().is_empty() {
                    let nv = encode_select_val(&mut vm.heap, buf.as_slice());
                    let sr = store_lvalue_arg_maybe_tied(vm, args[0], nv);
                    vm.heap.release(nv);
                    sr?;
                }
            }
            if let Some(buf) = w_vec {
                if !buf.as_slice().is_empty() {
                    let nv = encode_select_val(&mut vm.heap, buf.as_slice());
                    let sr = store_lvalue_arg_maybe_tied(vm, args[1], nv);
                    vm.heap.release(nv);
                    sr?;
                }
            }
            if let Some(buf) = e_vec {
                if !buf.as_slice().is_empty() {
                    let nv = encode_select_val(&mut vm.heap, buf.as_slice());
                    let sr = store_lvalue_arg_maybe_tied(vm, args[2], nv);
                    vm.heap.release(nv);
                    sr?;
                }
            }
            if ctx == Context::List {
                vm.list_buf.clear();
                vm.list_buf.push(Value::from_i48_unchecked(nready as i64));
                vm.list_buf.push(Value::from_f64(0.0));
                Ok(Value::from_i48_unchecked(2))
            } else {
                Ok(Value::from_i48_unchecked(nready as i64))
            }
        }
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::from_i48_unchecked(-1))
        }
    }
}

#[cold]
#[inline(never)]
pub fn pack_sockaddr_in_bytes(port: u16, ip: [u8; 4]) -> Vec<u8> {
    let mut out = vec![0u8; 16];
    if crate::platform::is_bsd_sockaddr() {
        out[0] = 16;
        out[1] = crate::platform::AF_INET as u8;
    } else {
        let fam = (crate::platform::AF_INET as u16).to_ne_bytes();
        out[0] = fam[0];
        out[1] = fam[1];
    }
    let pb = port.to_be_bytes();
    out[2] = pb[0];
    out[3] = pb[1];
    out[4..8].copy_from_slice(&ip);
    out
}

#[cold]
#[inline(never)]
pub fn unpack_sockaddr_in_bytes(bytes: &[u8]) -> Option<(u16, [u8; 4])> {
    if bytes.len() < 8 {
        return None;
    }
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let ip = [bytes[4], bytes[5], bytes[6], bytes[7]];
    Some((port, ip))
}

#[cold]
#[inline(never)]
pub fn pack_sockaddr_un_bytes(path: &str) -> Vec<u8> {
    let pbytes = path.as_bytes();
    let max_len = pbytes.len().min(104);
    let mut out = Vec::with_capacity(2 + max_len + 1);
    if crate::platform::is_bsd_sockaddr() {
        let slen = (2 + max_len + 1).min(255) as u8;
        out.push(slen);
        out.push(crate::platform::AF_UNIX as u8);
    } else {
        let fam = (crate::platform::AF_UNIX as u16).to_ne_bytes();
        out.push(fam[0]);
        out.push(fam[1]);
    }
    out.extend_from_slice(&pbytes[..max_len]);
    out.push(0);
    out
}

#[cold]
#[inline(never)]
pub fn unpack_sockaddr_un_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    let rest = &bytes[2..];
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

#[cold]
#[inline(never)]
fn builtin_socket(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 4 {
        return Ok(Value::UNDEF);
    }
    if vm.taint_mode != 0 {
        check_taint_args(vm, &args[1..], "dependency in socket")?;
    }
    #[cfg(target_arch = "wasm32")]
    {
        set_os_errno(vm, 38);
        return Ok(Value::UNDEF);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let (d_f, d_t) = arg_to_f64_tainted(vm, args[1])?;
        let (t_f, t_t) = arg_to_f64_tainted(vm, args[2])?;
        let (p_f, p_t) = arg_to_f64_tainted(vm, args[3])?;
        if vm.taint_mode != 0 && (d_t || t_t || p_t) {
            vm.check_taint_op("dependency in socket")?;
        }
        let domain = if !vm.overloads.is_empty() && vm.is_overloaded(args[1]) { d_f as i64 as i32 } else { args[1].to_i64(&vm.heap) as i32 };
        let ty = if !vm.overloads.is_empty() && vm.is_overloaded(args[2]) { t_f as i64 as i32 } else { args[2].to_i64(&vm.heap) as i32 };
        let _proto = if !vm.overloads.is_empty() && vm.is_overloaded(args[3]) { p_f as i64 as i32 } else { args[3].to_i64(&vm.heap) as i32 };
        let mut io = IoObj::from_in_memory_read(Vec::new());
        io.inner = IoInner::Closed;
        io.binmode = true;
        io.autoflush = true;
        io.name = "<socket>".to_owned();
        let io_id = vm.heap.alloc_io(io);
        vm.ext_state_mut::<HashMap<u32, PendingSocket>>(EXT_PENDING_SOCKETS)
            .insert(
                io_id.0,
                PendingSocket {
                    domain,
                    ty,
                    opts: Vec::new(),
                },
            );
        let res = store_fh_arg(vm, args[0], io_id);
        vm.heap.release_id(io_id);
        res?;
        Ok(Value::ONE)
    }
}

#[cold]
#[inline(never)]
fn builtin_bind(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    if vm.taint_mode != 0 {
        check_taint_args(vm, &args[1..], "dependency in bind")?;
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = vm;
        return Ok(Value::UNDEF);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if args[0].deref_cell(&vm.heap).is_undef() {
            return Err(vm.err_at("Bad symbol for filehandle"));
        }
        let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
            set_os_errno(vm, 9);
            return Ok(Value::UNDEF);
        };
        let (addr_s, addr_t) = arg_to_pathname_tainted(vm, args[1])?;
        if vm.taint_mode != 0 && addr_t {
            vm.check_taint_op("dependency in bind")?;
        }
        let addr_bytes = perl_str_to_raw_bytes(&addr_s, false);
        let pending = vm
            .ext_state_mut::<HashMap<u32, PendingSocket>>(EXT_PENDING_SOCKETS)
            .remove(&io_id.0);
        let domain = pending
            .as_ref()
            .map(|p| p.domain)
            .unwrap_or(crate::platform::AF_INET);
        if domain == crate::platform::AF_UNIX {
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            {
                let Some(path) = unpack_sockaddr_un_bytes(&addr_bytes) else {
                    set_os_errno(vm, 22);
                    return Ok(Value::UNDEF);
                };
                match vm.sysops.unix_bind(Path::new(&path)) {
                    Ok(listener) => {
                        if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                            io.inner = IoInner::UnixListener(listener);
                            io.eof = false;
                            io.is_eof_reached = false;
                            io.name = path;
                        }
                        return Ok(Value::ONE);
                    }
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        return Ok(Value::UNDEF);
                    }
                }
            }
            #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
            {
                set_os_errno(vm, 38);
                return Ok(Value::UNDEF);
            }
        }
        let Some((port, ip)) = unpack_sockaddr_in_bytes(&addr_bytes) else {
            set_os_errno(vm, 22);
            return Ok(Value::UNDEF);
        };
        let sa = SocketAddr::from((Ipv4Addr::from(ip), port));
        match vm.sysops.tcp_bind(&sa.to_string()) {
            Ok(listener) => {
                if let Some(p) = pending {
                    #[cfg(all(unix, not(target_arch = "wasm32")))]
                    {
                        use std::os::unix::io::AsRawFd;
                        let fd = listener.as_raw_fd();
                        for (lvl, opt, val) in p.opts {
                            let _ = vm.sysops.setsockopt_int(fd, lvl, opt, val);
                        }
                    }
                    let _ = p.ty;
                }
                if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                    io.inner = IoInner::TcpListener(listener);
                    io.eof = false;
                    io.is_eof_reached = false;
                }
                Ok(Value::ONE)
            }
            Err(e) => {
                set_os_errno(vm, e.errno());
                Ok(Value::UNDEF)
            }
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_listen(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.is_empty() {
        return Ok(Value::UNDEF);
    }
    #[cfg(target_arch = "wasm32")]
    {
        set_os_errno(vm, 38);
        return Ok(Value::UNDEF);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if args[0].deref_cell(&vm.heap).is_undef() {
            return Err(vm.err_at("Bad symbol for filehandle"));
        }
        let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
            set_os_errno(vm, 9);
            return Ok(Value::UNDEF);
        };
        let ok = match vm.heap.get(io_id) {
            Some(HeapObj::Io(io)) => match &io.inner {
                IoInner::TcpListener(_) => true,
                #[cfg(all(unix, not(target_arch = "wasm32")))]
                IoInner::UnixListener(_) => true,
                _ => false,
            },
            _ => false,
        };
        if ok {
            Ok(Value::ONE)
        } else {
            set_os_errno(vm, 22);
            Ok(Value::UNDEF)
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_accept(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    #[cfg(target_arch = "wasm32")]
    {
        set_os_errno(vm, 38);
        return Ok(Value::UNDEF);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Some(rv) = autovivify_fh_cell_if_undef(vm, args[0])? {
            vm.heap.release(rv);
        }
        if args[1].deref_cell(&vm.heap).is_undef()
            && (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::STRICT_REFS) != 0
        {
            return Err(vm.err_at("Can't use an undefined value as a symbol reference"));
        }
        let Some(srv_id) = resolve_io_id_ext(vm, args[1]) else {
            set_os_errno(vm, 9);
            return Ok(Value::UNDEF);
        };
        enum Accepted {
            Tcp(std::net::TcpStream, Vec<u8>),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            Unix(std::os::unix::net::UnixStream, Vec<u8>),
        }
        let acc = match vm.heap.get(srv_id) {
            Some(HeapObj::Io(io)) => match &io.inner {
                IoInner::TcpListener(l) => match l.accept() {
                    Ok((stream, sa)) => {
                        let packed = match sa {
                            SocketAddr::V4(v4) => {
                                pack_sockaddr_in_bytes(v4.port(), v4.ip().octets())
                            }
                            SocketAddr::V6(_) => pack_sockaddr_in_bytes(sa.port(), [127, 0, 0, 1]),
                        };
                        Accepted::Tcp(stream, packed)
                    }
                    Err(e) => {
                        set_os_errno(vm, e.raw_os_error().unwrap_or(22));
                        return Ok(Value::UNDEF);
                    }
                },
                #[cfg(all(unix, not(target_arch = "wasm32")))]
                IoInner::UnixListener(l) => match l.accept() {
                    Ok((stream, ua)) => {
                        let path = ua
                            .as_pathname()
                            .map(|p| p.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        Accepted::Unix(stream, pack_sockaddr_un_bytes(&path))
                    }
                    Err(e) => {
                        set_os_errno(vm, e.raw_os_error().unwrap_or(22));
                        return Ok(Value::UNDEF);
                    }
                },
                _ => {
                    set_os_errno(vm, 22);
                    return Ok(Value::UNDEF);
                }
            },
            _ => return Ok(Value::UNDEF),
        };
        let (peer_io, packed) = match acc {
            Accepted::Tcp(s, p) => (IoObj::from_tcp_stream(s), p),
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            Accepted::Unix(s, p) => (IoObj::from_unix_stream(s), p),
        };
        let peer_id = vm.heap.alloc_io(peer_io);
        let res = store_fh_arg(vm, args[0], peer_id);
        vm.heap.release_id(peer_id);
        res?;
        Ok(vm.heap.alloc_str(raw_bytes_to_perl_str(&packed)))
    }
}

#[cold]
#[inline(never)]
fn builtin_connect(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    if vm.taint_mode != 0 {
        check_taint_args(vm, &args[1..], "dependency in connect")?;
    }
    #[cfg(target_arch = "wasm32")]
    {
        set_os_errno(vm, 38);
        return Ok(Value::UNDEF);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if args[0].deref_cell(&vm.heap).is_undef() {
            return Err(vm.err_at("Bad symbol for filehandle"));
        }
        let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
            set_os_errno(vm, 9);
            return Ok(Value::UNDEF);
        };
        let (addr_s, addr_t) = arg_to_pathname_tainted(vm, args[1])?;
        if vm.taint_mode != 0 && addr_t {
            vm.check_taint_op("dependency in connect")?;
        }
        let addr_bytes = perl_str_to_raw_bytes(&addr_s, false);
        let pending = vm
            .ext_state_mut::<HashMap<u32, PendingSocket>>(EXT_PENDING_SOCKETS)
            .remove(&io_id.0);
        let domain = pending
            .as_ref()
            .map(|p| p.domain)
            .unwrap_or(crate::platform::AF_INET);
        if domain == crate::platform::AF_UNIX {
            #[cfg(all(unix, not(target_arch = "wasm32")))]
            {
                let Some(path) = unpack_sockaddr_un_bytes(&addr_bytes) else {
                    set_os_errno(vm, 22);
                    return Ok(Value::UNDEF);
                };
                match vm.sysops.unix_connect(Path::new(&path)) {
                    Ok(stream) => {
                        if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                            io.inner = IoInner::UnixStream(stream);
                            io.eof = false;
                            io.is_eof_reached = false;
                            io.name = path;
                        }
                        return Ok(Value::ONE);
                    }
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        return Ok(Value::UNDEF);
                    }
                }
            }
            #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
            {
                set_os_errno(vm, 38);
                return Ok(Value::UNDEF);
            }
        }
        let Some((port, ip)) = unpack_sockaddr_in_bytes(&addr_bytes) else {
            set_os_errno(vm, 22);
            return Ok(Value::UNDEF);
        };
        let sa = SocketAddr::from((Ipv4Addr::from(ip), port));
        match vm.sysops.tcp_connect(&sa.to_string()) {
            Ok(stream) => {
                if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                    io.inner = IoInner::TcpStream(stream);
                    io.eof = false;
                    io.is_eof_reached = false;
                }
                Ok(Value::ONE)
            }
            Err(e) => {
                set_os_errno(vm, e.errno());
                Ok(Value::UNDEF)
            }
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_setsockopt(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 4 {
        return Ok(Value::UNDEF);
    }
    let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
        set_os_errno(vm, 9);
        return Ok(Value::UNDEF);
    };
    let level = args[1].to_i64(&vm.heap) as i32;
    let optname = args[2].to_i64(&vm.heap) as i32;
    let val = if let Some(n) = args[3].as_exact_int(&vm.heap) {
        n as i32
    } else {
        let s = args[3].to_perl_string(&vm.heap, &vm.interner).into_owned();
        let b = perl_str_to_raw_bytes(&s, false);
        if b.len() >= 4 {
            i32::from_ne_bytes([b[0], b[1], b[2], b[3]])
        } else {
            args[3].to_i64(&vm.heap) as i32
        }
    };
    let fd_opt = vm
        .heap
        .get(io_id)
        .and_then(|o| match o {
            HeapObj::Io(io) => io.fileno(),
            _ => None,
        });
    if let Some(fd) = fd_opt {
        match vm.sysops.setsockopt_int(fd, level, optname, val) {
            Ok(()) => Ok(Value::ONE),
            Err(e) => {
                set_os_errno(vm, e.errno());
                Ok(Value::UNDEF)
            }
        }
    } else {
        if let Some(p) = vm
            .ext_state_mut::<HashMap<u32, PendingSocket>>(EXT_PENDING_SOCKETS)
            .get_mut(&io_id.0)
        {
            p.opts.push((level, optname, val));
        }
        Ok(Value::ONE)
    }
}

#[cold]
#[inline(never)]
fn builtin_getsockopt(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 3 {
        return Ok(Value::UNDEF);
    }
    let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
        set_os_errno(vm, 9);
        return Ok(Value::UNDEF);
    };
    let level = args[1].to_i64(&vm.heap) as i32;
    let optname = args[2].to_i64(&vm.heap) as i32;
    let fd_opt = vm.heap.get(io_id).and_then(|o| match o {
        HeapObj::Io(io) => io.fileno(),
        _ => None,
    });
    let Some(fd) = fd_opt else {
        let pending_val = vm
            .ext_state::<HashMap<u32, PendingSocket>>(EXT_PENDING_SOCKETS)
            .and_then(|ps| ps.get(&io_id.0))
            .map(|p| {
                p.opts
                    .iter()
                    .rev()
                    .find(|&&(l, o, _)| l == level && o == optname)
                    .map(|&(_, _, v)| v)
                    .unwrap_or(0)
            });
        if let Some(v) = pending_val {
            return Ok(vm.heap.alloc_str(raw_bytes_to_perl_str(&v.to_ne_bytes())));
        }
        set_os_errno(vm, 22);
        return Ok(Value::UNDEF);
    };
    match vm.sysops.getsockopt_int(fd, level, optname) {
        Ok(v) => Ok(vm.heap.alloc_str(raw_bytes_to_perl_str(&v.to_ne_bytes()))),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::UNDEF)
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_getsockname(vm: &mut Vm, args: &[Value], peer: bool) -> VmResult<Value> {
    let Some(&fh) = args.first() else {
        return Ok(Value::UNDEF);
    };
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (vm, fh, peer);
        return Ok(Value::UNDEF);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let Some(io_id) = resolve_io_id_ext(vm, fh) else {
            set_os_errno(vm, 9);
            return Ok(Value::UNDEF);
        };
        let packed = match vm.heap.get(io_id) {
            Some(HeapObj::Io(io)) => match &io.inner {
                IoInner::TcpListener(l) if !peer => l.local_addr().ok().map(|sa| match sa {
                    SocketAddr::V4(v4) => pack_sockaddr_in_bytes(v4.port(), v4.ip().octets()),
                    SocketAddr::V6(_) => pack_sockaddr_in_bytes(sa.port(), [127, 0, 0, 1]),
                }),
                IoInner::TcpStream(s) => {
                    let addr = if peer { s.peer_addr() } else { s.local_addr() };
                    addr.ok().map(|sa| match sa {
                        SocketAddr::V4(v4) => pack_sockaddr_in_bytes(v4.port(), v4.ip().octets()),
                        SocketAddr::V6(_) => pack_sockaddr_in_bytes(sa.port(), [127, 0, 0, 1]),
                    })
                }
                #[cfg(all(unix, not(target_arch = "wasm32")))]
                IoInner::UnixListener(l) if !peer => l.local_addr().ok().map(|ua| {
                    let p = ua.as_pathname().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
                    pack_sockaddr_un_bytes(&p)
                }),
                #[cfg(all(unix, not(target_arch = "wasm32")))]
                IoInner::UnixStream(s) => {
                    let addr = if peer { s.peer_addr() } else { s.local_addr() };
                    addr.ok().map(|ua| {
                        let p = ua.as_pathname().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
                        pack_sockaddr_un_bytes(&p)
                    })
                }
                _ => None,
            },
            _ => None,
        };
        match packed {
            Some(b) => Ok(vm.heap.alloc_str(raw_bytes_to_perl_str(&b))),
            None => {
                set_os_errno(vm, 22);
                Ok(Value::UNDEF)
            }
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_shutdown(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    #[cfg(target_arch = "wasm32")]
    {
        set_os_errno(vm, 38);
        return Ok(Value::UNDEF);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if args[0].deref_cell(&vm.heap).is_undef() {
            return Err(vm.err_at("Bad symbol for filehandle"));
        }
        let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
            set_os_errno(vm, 9);
            return Ok(Value::UNDEF);
        };
        let how_i = args[1].to_i64(&vm.heap) as i32;
        let how = match how_i {
            0 => Shutdown::Read,
            1 => Shutdown::Write,
            _ => Shutdown::Both,
        };
        let res = match vm.heap.get(io_id) {
            Some(HeapObj::Io(io)) => match &io.inner {
                IoInner::TcpStream(s) => s.shutdown(how).map_err(|e| e.raw_os_error().unwrap_or(22)),
                #[cfg(all(unix, not(target_arch = "wasm32")))]
                IoInner::UnixStream(s) => s.shutdown(how).map_err(|e| e.raw_os_error().unwrap_or(22)),
                #[cfg(all(unix, not(target_arch = "wasm32")))]
                IoInner::RawFd { fd, .. } => {
                    vm.sysops.shutdown_fd(*fd, how_i).map_err(|e| e.errno())
                }
                _ => Err(22),
            },
            _ => Err(9),
        };
        match res {
            Ok(()) => Ok(Value::ONE),
            Err(errno) => {
                set_os_errno(vm, errno);
                Ok(Value::UNDEF)
            }
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_send(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 3 {
        return Ok(Value::UNDEF);
    }
    let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
        set_os_errno(vm, 9);
        return Ok(Value::UNDEF);
    };
    if matches!(vm.heap.get(io_id), Some(HeapObj::Io(io)) if io.utf8_layer) {
        return Err("send() on :utf8 handles is not supported\n".to_owned());
    }
    let is_u = crate::stdlib::is_utf8_flagged(vm, args[1]);
    let s = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
    let bytes = perl_str_to_raw_bytes(&s, is_u);
    let flags = args[2].to_i64(&vm.heap) as i32;
    let fd_opt = vm.heap.get(io_id).and_then(|o| match o {
        HeapObj::Io(io) => io.fileno(),
        _ => None,
    });
    if let Some(fd) = fd_opt {
        if flags == 0 {
            match vm.sysops.write_fd(fd, &bytes) {
                Ok(n) => return Ok(Value::from_i64(n as i64, &mut vm.heap)),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    return Ok(Value::UNDEF);
                }
            }
        }
        match vm.sysops.send_fd(fd, &bytes, flags) {
            Ok(n) => return Ok(Value::from_i64(n as i64, &mut vm.heap)),
            Err(e) => {
                set_os_errno(vm, e.errno());
                return Ok(Value::UNDEF);
            }
        }
    }
    let old_io_bytes = match vm.heap.get(io_id) {
        Some(HeapObj::Io(io)) => io.in_memory_bytes(),
        _ => 0,
    };
    if let Some(HeapObj::Io(io)) = vm.heap.get(io_id) {
        if let Some(proj) = io.in_memory_projected_len(bytes.len()) {
            vm.check_str_budget(proj)?;
            let is_sparse_seek = match &io.inner {
                IoInner::InMemoryRw(cursor, _) => {
                    let cur_len = cursor.get_ref().len();
                    proj.saturating_sub(cur_len) > bytes.len() && proj > 64 * 1024
                }
                _ => false,
            };
            let next_io_cap = if proj > old_io_bytes {
                if is_sparse_seek {
                    proj
                } else {
                    proj.checked_next_power_of_two().unwrap_or(proj)
                }
            } else {
                old_io_bytes
            };
            vm.check_heap_budget_add(next_io_cap.saturating_sub(old_io_bytes))?;
        }
    }
    let sysops = std::sync::Arc::clone(&vm.sysops);
    let mut new_io_bytes = old_io_bytes;
    let res = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
        let r = io.syswrite_with(&bytes, &SysOpsIoHost(sysops.as_ref()));
        new_io_bytes = io.in_memory_bytes();
        Some(r)
    } else {
        None
    };
    if new_io_bytes != old_io_bytes {
        vm.heap.record_container_delta(old_io_bytes, new_io_bytes);
    }
    match res {
        Some(Ok(n)) => Ok(Value::from_i64(n as i64, &mut vm.heap)),
        Some(Err(e)) => {
            if e.kind() == std::io::ErrorKind::OutOfMemory {
                return Err("Out of memory during string extend\n".to_owned());
            }
            set_os_errno(vm, e.raw_os_error().unwrap_or(22));
            Ok(Value::UNDEF)
        }
        None => Ok(Value::UNDEF),
    }
}

#[cold]
#[inline(never)]
fn builtin_recv(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 4 {
        return Ok(Value::UNDEF);
    }
    if vm.is_lvalue_slot_readonly(args[1])
        || !matches!(
            args[1]
                .as_ref_target(&vm.heap)
                .or_else(|| args[1].as_heap())
                .and_then(|id| vm.heap.get(id)),
            Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
        )
    {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
        set_os_errno(vm, 9);
        return Ok(Value::UNDEF);
    };
    if matches!(vm.heap.get(io_id), Some(HeapObj::Io(io)) if io.utf8_layer) {
        return Err("recv() on :utf8 handles is not supported\n".to_owned());
    }
    let len = args[2].to_i64(&vm.heap).max(0) as usize;
    vm.check_str_budget(len)?;
    let flags = args[3].to_i64(&vm.heap) as i32;
    let mut buf: Vec<u8> = Vec::new();
    buf.try_reserve(len)
        .map_err(|_| "Out of memory during recv\n".to_owned())?;
    buf.extend(std::iter::repeat(0u8).take(len));
    let fd_opt = vm.heap.get(io_id).and_then(|o| match o {
        HeapObj::Io(io) => io.fileno(),
        _ => None,
    });
    let n = if let Some(fd) = fd_opt {
        if flags == 0 {
            match vm.sysops.read_fd(fd, &mut buf) {
                Ok(n) => n,
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    return Ok(Value::UNDEF);
                }
            }
        } else {
            match vm.sysops.recv_fd(fd, &mut buf, flags) {
                Ok(n) => n,
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    return Ok(Value::UNDEF);
                }
            }
        }
    } else if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
        match io.sysread(len) {
            Ok(v) => {
                let n = v.len();
                buf = v;
                n
            }
            Err(e) => {
                set_os_errno(vm, e.raw_os_error().unwrap_or(22));
                return Ok(Value::UNDEF);
            }
        }
    } else {
        return Ok(Value::UNDEF);
    };
    buf.truncate(n);
    let raw_sv = vm.heap.alloc_str(raw_bytes_to_perl_str(&buf));
    let sv = taint_fresh_str(vm, raw_sv);
    let wres = store_scalar_arg(vm, args[1], sv);
    vm.heap.release(sv);
    wres?;
    Ok(vm.heap.alloc_str(String::new()))
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
#[cold]
#[inline(never)]
fn builtin_socketpair(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 5 {
        return Ok(Value::UNDEF);
    }
    if vm.taint_mode != 0 {
        check_taint_args(vm, &args[2..], "dependency in socketpair")?;
    }
    let (d_f, d_t) = arg_to_f64_tainted(vm, args[2])?;
    let (t_f, t_t) = arg_to_f64_tainted(vm, args[3])?;
    let (p_f, p_t) = arg_to_f64_tainted(vm, args[4])?;
    if vm.taint_mode != 0 && (d_t || t_t || p_t) {
        vm.check_taint_op("dependency in socketpair")?;
    }
    let domain = if !vm.overloads.is_empty() && vm.is_overloaded(args[2]) { d_f as i64 as i32 } else { args[2].to_i64(&vm.heap) as i32 };
    let ty = if !vm.overloads.is_empty() && vm.is_overloaded(args[3]) { t_f as i64 as i32 } else { args[3].to_i64(&vm.heap) as i32 };
    let proto = if !vm.overloads.is_empty() && vm.is_overloaded(args[4]) { p_f as i64 as i32 } else { args[4].to_i64(&vm.heap) as i32 };
    match vm.sysops.socketpair(domain, ty, proto) {
        Ok((fd0, fd1)) => {
            let id0 = vm.heap.alloc_io(IoObj::from_raw_fd(fd0, true, true));
            let id1 = vm.heap.alloc_io(IoObj::from_raw_fd(fd1, true, true));
            let res0 = store_fh_arg_at(vm, args[0], id0, 0);
            let res1 = if res0.is_ok() {
                store_fh_arg_at(vm, args[1], id1, 1)
            } else {
                Ok(())
            };
            vm.heap.release_id(id0);
            vm.heap.release_id(id1);
            res0?;
            res1?;
            Ok(Value::ONE)
        }
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::UNDEF)
        }
    }
}

#[cfg(not(all(unix, not(target_arch = "wasm32"))))]
#[cold]
#[inline(never)]
fn builtin_socketpair(vm: &mut Vm, _args: &[Value]) -> VmResult<Value> {
    set_os_errno(vm, 38);
    Ok(Value::UNDEF)
}

#[inline(never)]
fn perl_raw_byte_at(s: &str, byte_idx: usize) -> Option<u8> {
    let raw = s.as_bytes();
    if s.is_ascii() || raw.iter().any(|&b| b >= 0xC4) {
        return raw.get(byte_idx).copied();
    }
    // Latin-1 string (every codepoint is <= 0xFF: 1-byte ASCII or 2-byte 0xC2/0xC3):
    // walk directly with zero heap allocations.
    let mut i = 0usize;
    let mut cur = 0usize;
    let len = raw.len();
    while i < len {
        let b0 = raw[i];
        let val = if b0 < 0x80 {
            i += 1;
            b0
        } else if i + 1 < len {
            let b1 = raw[i + 1];
            i += 2;
            ((b0 & 0x03) << 6) | (b1 & 0x3F)
        } else {
            i += 1;
            b0
        };
        if cur == byte_idx {
            return Some(val);
        }
        cur += 1;
    }
    None
}

#[inline(never)]
pub fn perl_vec_get(s: &str, off: usize, bits: usize) -> u64 {
    match bits {
        1 | 2 | 4 => {
            let bit_pos = off.saturating_mul(bits);
            let byte_idx = bit_pos / 8;
            let shift = bit_pos % 8;
            let Some(b) = perl_raw_byte_at(s, byte_idx) else {
                return 0;
            };
            let mask = (1u8 << bits) - 1;
            ((b >> shift) & mask) as u64
        }
        8 => perl_raw_byte_at(s, off).unwrap_or(0) as u64,
        16 | 32 | 64 => {
            let bytes = perl_str_to_raw_bytes(s, false);
            let nbytes = bits / 8;
            let byte_idx = off.saturating_mul(nbytes);
            if byte_idx >= bytes.len() {
                return 0;
            }
            let mut acc = 0u64;
            for j in 0..nbytes {
                let b = bytes.get(byte_idx + j).copied().unwrap_or(0);
                acc = (acc << 8) | (b as u64);
            }
            acc
        }
        _ => 0,
    }
}

#[inline(never)]
pub fn perl_vec_set(s: &mut String, off: usize, bits: usize, val: u64) {
    const MAX_VEC_BYTES: usize = 64 * 1024 * 1024;
    let mut bytes = perl_str_to_raw_bytes(s, false);
    match bits {
        1 | 2 | 4 => {
            let Some(bit_pos) = off.checked_mul(bits) else {
                return;
            };
            let byte_idx = bit_pos / 8;
            let shift = bit_pos % 8;
            let Some(need) = byte_idx.checked_add(1).filter(|&n| n <= MAX_VEC_BYTES) else {
                return;
            };
            if need > bytes.len() {
                let add = need - bytes.len();
                if bytes.try_reserve(add).is_err() {
                    return;
                }
                bytes.extend(std::iter::repeat(0u8).take(add));
            }
            let mask = (1u8 << bits) - 1;
            let v = (val as u8) & mask;
            bytes[byte_idx] = (bytes[byte_idx] & !(mask << shift)) | (v << shift);
        }
        8 | 16 | 32 | 64 => {
            let nbytes = bits / 8;
            let Some(byte_idx) = off.checked_mul(nbytes) else {
                return;
            };
            let Some(need) = byte_idx.checked_add(nbytes).filter(|&n| n <= MAX_VEC_BYTES) else {
                return;
            };
            if need > bytes.len() {
                let add = need - bytes.len();
                if bytes.try_reserve(add).is_err() {
                    return;
                }
                bytes.extend(std::iter::repeat(0u8).take(add));
            }
            for j in 0..nbytes {
                let shift = (nbytes - 1 - j) * 8;
                bytes[byte_idx + j] = ((val >> shift) & 0xFF) as u8;
            }
        }
        _ => return,
    }
    *s = raw_bytes_to_perl_str(&bytes);
}

#[cold]
#[inline(never)]
fn has_via_pushed_method(vm: &mut Vm, full_pkg: &str, via_pkg: &str) -> bool {
    let pushed_sym = vm.interner.intern("PUSHED");
    for pkg_name in [full_pkg, via_pkg] {
        let pkg_sym = vm.interner.intern(pkg_name);
        let mro = vm.linear_isa(pkg_sym);
        if mro.iter().any(|&p| vm.find_sub_in_pkg(p, pushed_sym).is_some()) {
            return true;
        }
    }
    false
}

#[cold]
#[inline(never)]
fn ensure_perlio_layer_loaded(vm: &mut Vm, layer_spec: &str) -> VmResult<Option<(i32, String)>> {
    for p in crate::gc::split_perlio_layers(layer_spec) {
        if p.is_empty() {
            continue;
        }
        if p.eq_ignore_ascii_case("mmap") {
            crate::stdlib::require_module(vm, "PerlIO")?;
            if let Err(e) = crate::stdlib::require_module(vm, "PerlIO::mmap") {
                if e.starts_with("Can't locate ") || e.starts_with("Attempt to reload ") {
                    return Ok(Some((22, format!("Unknown PerlIO layer \"{}\"", p))));
                }
                return Err(e);
            }
        } else if p.eq_ignore_ascii_case("scalar") {
            crate::stdlib::require_module(vm, "PerlIO")?;
            if let Err(e) = crate::stdlib::require_module(vm, "PerlIO::scalar") {
                if e.starts_with("Can't locate ") || e.starts_with("Attempt to reload ") {
                    return Ok(Some((22, format!("Unknown PerlIO layer \"{}\"", p))));
                }
                return Err(e);
            }
        } else if let Some(rest) = p.strip_prefix("encoding(") {
            if let Some(close_idx) = rest.find(')') {
                crate::stdlib::require_module(vm, "PerlIO")?;
                if let Err(e) = crate::stdlib::require_module(vm, "PerlIO::encoding") {
                    if e.starts_with("Can't locate ") || e.starts_with("Attempt to reload ") {
                        return Ok(Some((22, "Unknown PerlIO layer \"encoding\"".to_owned())));
                    }
                    return Err(e);
                }
                if let Err(e) = crate::stdlib::require_module(vm, "Encode") {
                    if e.starts_with("Can't locate ") || e.starts_with("Attempt to reload ") {
                        return Ok(Some((22, "Unknown PerlIO layer \"encoding\"".to_owned())));
                    }
                    return Err(e);
                }
                crate::stdlib::ensure_perlio_layer_nowarnings(vm);
                let trailing = &rest[close_idx + 1..];
                if !trailing.is_empty() {
                    let t = trailing.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'));
                    return Ok(Some((22, format!("Unknown PerlIO layer \"{}\"", t))));
                }
            }
        } else if let Some(rest) = p.strip_prefix("via(") {
            if let Some(close_idx) = rest.find(')') {
                crate::stdlib::require_module(vm, "PerlIO")?;
                if let Err(e) = crate::stdlib::require_module(vm, "PerlIO::via") {
                    if e.starts_with("Can't locate ") || e.starts_with("Attempt to reload ") {
                        return Ok(Some((22, "Unknown PerlIO layer \"via\"".to_owned())));
                    }
                    return Err(e);
                }
                let trailing = &rest[close_idx + 1..];
                if !trailing.is_empty() {
                    let t = trailing.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'));
                    return Ok(Some((22, format!("Unknown PerlIO layer \"{}\"", t))));
                }
                let via_pkg = rest[..close_idx].trim_matches(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'));
                if via_pkg.is_empty() {
                    return Ok(Some((22, "Cannot find package ''".to_owned())));
                }
                let full_pkg = format!("PerlIO::via::{}", via_pkg);
                if !has_via_pushed_method(vm, &full_pkg, via_pkg) {
                    if let Err(e1) = crate::stdlib::require_module(vm, &full_pkg) {
                        if !e1.starts_with("Can't locate ") && !e1.starts_with("Attempt to reload ") {
                            return Err(e1);
                        }
                    }
                    if !has_via_pushed_method(vm, &full_pkg, via_pkg) {
                        if let Err(e2) = crate::stdlib::require_module(vm, via_pkg) {
                            if !e2.starts_with("Can't locate ") && !e2.starts_with("Attempt to reload ") {
                                return Err(e2);
                            }
                        }
                    }
                    if !has_via_pushed_method(vm, &full_pkg, via_pkg) {
                        return Ok(Some((22, format!("Cannot find package '{}'", via_pkg))));
                    }
                }
            }
        }
    }
    Ok(None)
}

#[inline(never)]
fn builtin_open(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.is_empty() {
        return Ok(Value::ZERO);
    }
    if args.len() == 1 {
        let fh_name = if let Some(HeapObj::Glob(g)) = args[0]
            .as_ref_target(&vm.heap)
            .or_else(|| args[0].as_heap())
            .and_then(|id| vm.heap.get(id))
        {
            if g.name == SymId::EMPTY {
                String::new()
            } else if g.package == SymId::MAIN {
                vm.interner.resolve(g.name).to_owned()
            } else {
                format!(
                    "{}::{}",
                    vm.interner.resolve(g.package),
                    vm.interner.resolve(g.name)
                )
            }
        } else {
            args[0].to_perl_string(&vm.heap, &vm.interner).into_owned()
        };
        if fh_name.is_empty() {
            return Ok(Value::UNDEF);
        }
        let (pkg, sym) = split_pkg_sym(vm, &fh_name);
        let spec_v = vm.read_global_scalar_owned(pkg, sym)?;
        if !spec_v.is_defined(&vm.heap) {
            vm.heap.release(spec_v);
            set_os_errno(vm, 2);
            return Ok(Value::UNDEF);
        }
        let res = builtin_open(vm, &[args[0], spec_v]);
        vm.heap.release(spec_v);
        return res;
    }
    if (args[0].is_undef() && resolve_caller_fh_var_slot(vm, 0).is_none())
        || args[0].as_heap().is_some_and(|id| {
            matches!(vm.heap.get(id), Some(HeapObj::ScalarCell(_))) && vm.is_readonly(id)
        })
    {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    check_open_handle_conflict(vm, args[0])?;

    // Detect 2-arg forking pipe (`open(my $fh, "-|")` / `open(my $fh, "|-")`)
    let mut two_arg_spec: Option<(String, bool)> = None;
    if args.len() == 2 {
        let (raw_spec, spec_tainted) = arg_to_pathname_tainted(vm, args[1])?;
        let trimmed = raw_spec.trim();
        if trimmed == ">-" || trimmed == "<-" || trimmed == "-" {
            let is_write = trimmed == ">-";
            if vm.taint_mode != 0 && is_write {
                check_taint_args(vm, &args[1..], "dependency in open")?;
                if spec_tainted {
                    vm.check_taint_op("dependency in open")?;
                }
            }
            let std_sym = if is_write { SymId::STDOUT } else { SymId::STDIN };
            let res_io = if is_write && vm.capture_stdout.is_some() {
                Ok(IoObj::stdout())
            } else {
                let sysops = std::sync::Arc::clone(&vm.sysops);
                match vm.get_std_io(std_sym) {
                    Some(src_id) => match vm.heap.get_mut(src_id) {
                        Some(HeapObj::Io(src_io)) => {
                            src_io.dup_handle_with(!is_write, is_write, &SysOpsIoHost(sysops.as_ref()))
                        }
                        _ => Err(std::io::Error::from_raw_os_error(9)),
                    },
                    None => Err(std::io::Error::from_raw_os_error(9)),
                }
            };
            let res_io = match res_io {
                Ok(io) => io,
                Err(e) => {
                    set_os_errno(vm, e.raw_os_error().unwrap_or(perlrs_sys::sysops::EPERM));
                    return Ok(Value::UNDEF);
                }
            };
            let io_id = vm.heap.alloc_io(res_io);
            let res = store_fh_arg(vm, args[0], io_id);
            vm.heap.release_id(io_id);
            res?;
            return Ok(Value::ONE);
        }
        if trimmed == "-|" || trimmed == "|-" {
            let is_read = trimmed == "-|";
            if vm.taint_mode != 0 {
                if args.len() > 2 {
                    check_taint_env(vm)?;
                }
                check_taint_args(vm, &args[1..], "dependency in piped open")?;
                if spec_tainted {
                    vm.check_taint_op("dependency in piped open")?;
                }
            }
            if vm.capture_stdout.is_some() {
                set_os_errno(vm, 38);
                return Ok(Value::UNDEF);
            }
            vm.heap.flush_all_io();
            let (rfd, wfd) = match vm.sysops.pipe() {
                Ok(pair) => pair,
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    return Ok(Value::UNDEF);
                }
            };
            match vm.sysops.fork() {
                Ok(0) => {
                    if is_read {
                        let _ = vm.sysops.close_fd(rfd);
                        let _ = vm.sysops.dup2(wfd, 1);
                        if wfd != 1 {
                            let _ = vm.sysops.close_fd(wfd);
                        }
                    } else {
                        let _ = vm.sysops.close_fd(wfd);
                        let _ = vm.sysops.dup2(rfd, 0);
                        if rfd != 0 {
                            let _ = vm.sysops.close_fd(rfd);
                        }
                    }
                    vm.is_forked_child = true;
                    let pid = Value::from_i48_unchecked(crate::platform::process_id());
                    vm.set_global_scalar(SymId::MAIN, SymId::PID, pid);
                    return Ok(Value::ZERO);
                }
                Ok(pid) => {
                    #[cfg(all(unix, not(target_arch = "wasm32")))]
                    {
                        let io_id = if is_read {
                            let _ = vm.sysops.close_fd(wfd);
                            vm.heap.alloc_io(IoObj::from_raw_fd(rfd, true, false))
                        } else {
                            let _ = vm.sysops.close_fd(rfd);
                            vm.heap.alloc_io(IoObj::from_raw_fd(wfd, false, true))
                        };
                        vm.forked_pipe_pids.insert(io_id.0, pid);
                        let res = store_fh_arg(vm, args[0], io_id);
                        vm.heap.release_id(io_id);
                        res?;
                        return Ok(Value::from_i64(pid as i64, &mut vm.heap));
                    }
                    #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
                    {
                        let _ = pid;
                        return Ok(Value::UNDEF);
                    }
                }
                Err(e) => {
                    let _ = vm.sysops.close_fd(rfd);
                    let _ = vm.sysops.close_fd(wfd);
                    set_os_errno(vm, e.errno());
                    return Ok(Value::UNDEF);
                }
            }
        }
        two_arg_spec = Some((raw_spec, spec_tainted));
    }

    let (mode, target_val, target_owned, mut spec_or_mode_tainted) = if args.len() >= 3 {
        let (m, mt) = arg_to_pathname_tainted(vm, args[1])?;
        (m, args[2], false, mt)
    } else {
        let (s, st) = two_arg_spec.unwrap_or_else(|| {
            (
                args[1].to_perl_string(&vm.heap, &vm.interner).into_owned(),
                vm.taint_mode != 0 && vm.is_value_tainted(args[1]),
            )
        });
        let trimmed = s.trim_start();
        if let Some(rest) = trimmed.strip_prefix(">&=") {
            (">&=".to_owned(), vm.heap.alloc_str(rest.trim_start().to_owned()), true, st)
        } else if let Some(rest) = trimmed.strip_prefix("<&=") {
            ("<&=".to_owned(), vm.heap.alloc_str(rest.trim_start().to_owned()), true, st)
        } else if let Some(rest) = trimmed.strip_prefix(">&") {
            (">&".to_owned(), vm.heap.alloc_str(rest.trim_start().to_owned()), true, st)
        } else if let Some(rest) = trimmed.strip_prefix("<&") {
            ("<&".to_owned(), vm.heap.alloc_str(rest.trim_start().to_owned()), true, st)
        } else if let Some(rest) = trimmed.strip_prefix("|-") {
            ("|-".to_owned(), vm.heap.alloc_str(rest.trim_start().to_owned()), true, st)
        } else if let Some(rest) = trimmed.strip_prefix("-|") {
            ("-|".to_owned(), vm.heap.alloc_str(rest.trim_start().to_owned()), true, st)
        } else if let Some(rest) = trimmed.strip_prefix('|') {
            ("|-".to_owned(), vm.heap.alloc_str(rest.trim_start().to_owned()), true, st)
        } else if let Some(rest) = trimmed.strip_suffix('|') {
            ("-|".to_owned(), vm.heap.alloc_str(rest.trim_end().to_owned()), true, st)
        } else if let Some(rest) = trimmed.strip_prefix(">>") {
            let p = rest.trim_start();
            (">>".to_owned(), vm.heap.alloc_str(p.strip_suffix('\0').unwrap_or(p).to_owned()), true, st)
        } else if let Some(rest) = trimmed.strip_prefix("+<") {
            let p = rest.trim_start();
            ("+<".to_owned(), vm.heap.alloc_str(p.strip_suffix('\0').unwrap_or(p).to_owned()), true, st)
        } else if let Some(rest) = trimmed.strip_prefix("+>") {
            let p = rest.trim_start();
            ("+>".to_owned(), vm.heap.alloc_str(p.strip_suffix('\0').unwrap_or(p).to_owned()), true, st)
        } else if let Some(rest) = trimmed.strip_prefix('>') {
            let p = rest.trim_start();
            (">".to_owned(), vm.heap.alloc_str(p.strip_suffix('\0').unwrap_or(p).to_owned()), true, st)
        } else if let Some(rest) = trimmed.strip_prefix('<') {
            let p = rest.trim_start();
            ("<".to_owned(), vm.heap.alloc_str(p.strip_suffix('\0').unwrap_or(p).to_owned()), true, st)
        } else {
            ("<".to_owned(), vm.heap.alloc_str(s.strip_suffix('\0').unwrap_or(&s).to_owned()), true, st)
        }
    };

    // Handle dup modes (`>&`, `<&`, `>&=`, `<&=`, `+>&`, `+<&`)
    let base_mode = mode.split(':').next().unwrap_or("").trim();
    if args.len() >= 3 {
        if base_mode == ">>>" {
            let _ = vm.emit_runtime_warning(vm.err_at("Invalid separator character '>' in PerlIO layer spec"));
            if target_owned {
                vm.heap.release(target_val);
            }
            return Err(vm.err_at_cur_parts("Unknown open() mode '", &mode, "'"));
        }
        let valid_3arg_mode = matches!(
            base_mode,
            "<" | ">" | ">>" | "+<" | "+>" | "+>>" | "-|" | "|-" | "<&" | ">&" | "<&=" | ">&="
                | "+<&" | "+>&"
        );
        if !valid_3arg_mode {
            if target_owned {
                vm.heap.release(target_val);
            }
            return Err(vm.err_at_cur_parts("Unknown open() mode '", &mode, "'"));
        }
    }
    if matches!(base_mode, ">&" | "<&" | ">&=" | "<&=" | "+>&" | "+<&") {
        let writable = base_mode.contains('>');
        let readable = base_mode.contains('<') || base_mode.starts_with('+');
        if vm.taint_mode != 0 && writable {
            if let Err(e) = check_taint_args(vm, &args[1..], "dependency in open")
                .and_then(|()| vm.require_untainted(target_val, "dependency in open"))
                .and_then(|()| {
                    if spec_or_mode_tainted {
                        vm.check_taint_op("dependency in open")
                    } else {
                        Ok(())
                    }
                })
            {
                if target_owned {
                    vm.heap.release(target_val);
                }
                return Err(e);
            }
        }
        let is_fdopen = base_mode.ends_with('=');
        let mut res_io: Option<IoObj> = None;
        let mut err_no = 9i32;
        let mut bad_fh_name: Option<String> = None;

        if let Some(src_id) = resolve_io_id_ext(vm, target_val) {
            if let Some(HeapObj::Io(src_io)) = vm.heap.get_mut(src_id) {
                // On fdopen (`<&=` / `>&=`) of a popen handle, detach child wait ownership from src
                // so closing the original handle doesn't block waiting on the dupped process.
                if is_fdopen {
                    match &mut src_io.inner {
                        IoInner::PipeRead(_, ref mut ch) | IoInner::PipeWrite(_, ref mut ch) => {
                            let _ = ch.take();
                        }
                        _ => {}
                    }
                    #[cfg(all(unix, not(target_arch = "wasm32")))]
                    if let Some(fd) = src_io.fileno() {
                        match vm.sysops.dup(fd) {
                            Ok(probe_fd) => {
                                let _ = vm.sysops.close_fd(probe_fd);
                                let mut obj = IoObj::from_raw_fd(fd, readable, writable);
                                if let IoInner::RawFd { ref mut owned, .. } = obj.inner {
                                    *owned = false;
                                }
                                res_io = Some(obj);
                            }
                            Err(e) => err_no = e.errno(),
                        }
                    }
                }
                if res_io.is_none() {
                    let sysops = std::sync::Arc::clone(&vm.sysops);
                    match src_io.dup_handle_with(readable, writable, &SysOpsIoHost(sysops.as_ref())) {
                        Ok(obj) => res_io = Some(obj),
                        Err(e) => err_no = e.raw_os_error().unwrap_or(9),
                    }
                }
            }
        } else {
            let glob_alias_name: Option<String> = extract_glob_gc_id(vm, target_val).and_then(|gid| {
                let (gpkg, gname) = match vm.heap.get(gid) {
                    Some(HeapObj::Glob(g)) => (g.package, g.name),
                    _ => return None,
                };
                // If `*some_glob = 1` aliased a stash slot to `*main::1`, Perl reports
                // the original stash glob name from the call site (`Op::LoadGlobal { sigil: Glob }`).
                let mut aliased: Option<(SymId, SymId)> = None;
                if let Some(frame) = vm.frames.last() {
                    if let Some(sub) = vm.subs.get(frame.func_id as usize) {
                        let cur_ip = frame.ip.saturating_sub(1);
                        let start = cur_ip.saturating_sub(8);
                        for op in sub.ops[start..cur_ip].iter().rev() {
                            if let crate::bytecode::Op::LoadGlobal {
                                sigil: crate::bytecode::GlobalSigil::Glob,
                                pkg,
                                name,
                                ..
                            } = *op
                            {
                                aliased = Some((pkg, name));
                                break;
                            }
                        }
                    }
                }
                if aliased.is_none() {
                    for (&(sp, sn), &sgid) in &vm.stashes {
                        if sgid == gid && (sp != gpkg || sn != gname) {
                            aliased = Some((sp, sn));
                            break;
                        }
                    }
                }
                let (dp, dn) = aliased.unwrap_or((gpkg, gname));
                let ns = vm.interner.resolve(dn);
                if dp == SymId::MAIN {
                    Some(ns.to_owned())
                } else {
                    Some(format!("{}::{}", vm.interner.resolve(dp), ns))
                }
            });
            if let Some(gdisp) = glob_alias_name {
                bad_fh_name = Some(gdisp);
            } else {
            let (ts, ts_t) = match arg_to_pathname_tainted(vm, target_val) {
                Ok(pair) => pair,
                Err(e) => {
                    if target_owned {
                        vm.heap.release(target_val);
                    }
                    return Err(e);
                }
            };
            if vm.taint_mode != 0 && writable && ts_t {
                if target_owned {
                    vm.heap.release(target_val);
                }
                return Err(vm.check_taint_op("dependency in open").unwrap_err());
            }
            let trimmed_fd = ts.trim().strip_prefix('=').unwrap_or(ts.trim());
            let fd_mode = is_fdopen || ts.trim().starts_with('=');
            if let Ok(fd) = trimmed_fd.parse::<i32>() {
                #[cfg(all(unix, not(target_arch = "wasm32")))]
                {
                    if fd_mode {
                        match vm.sysops.dup(fd) {
                            Ok(probe_fd) => {
                                let _ = vm.sysops.close_fd(probe_fd);
                                let mut obj = IoObj::from_raw_fd(fd, readable, writable);
                                if let IoInner::RawFd { ref mut owned, .. } = obj.inner {
                                    *owned = false;
                                }
                                res_io = Some(obj);
                            }
                            Err(e) => err_no = e.errno(),
                        }
                    } else {
                        match vm.sysops.dup(fd) {
                            Ok(new_fd) => {
                                res_io = Some(IoObj::from_raw_fd(new_fd, readable, writable));
                            }
                            Err(e) => err_no = e.errno(),
                        }
                    }
                }
                #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
                {
                    let _ = (fd, fd_mode);
                    err_no = 38;
                }
            } else if !ts.is_empty() {
                let display = ts
                    .strip_prefix("*main::")
                    .or_else(|| ts.strip_prefix('*'))
                    .unwrap_or(&ts)
                    .to_owned();
                bad_fh_name = Some(display);
            }
            }
        }

        if target_owned {
            vm.heap.release(target_val);
        }
        if let Some(fh_name) = bad_fh_name {
            return Err(vm.err_at_cur_parts("Bad filehandle: ", &fh_name, ""));
        }
        let Some(mut new_io) = res_io else {
            set_os_errno(vm, err_no);
            return Ok(Value::UNDEF);
        };
        if let Some(rest_layer) = mode.split_once(':').map(|(_, r)| r) {
            if let Some((eno, msg)) = ensure_perlio_layer_loaded(vm, rest_layer)? {
                set_os_errno(vm, eno);
                let wmsg = format!("{} at {} line {}.\n", msg, vm.current_file(), vm.current_line());
                let _ = vm.emit_runtime_warning(wmsg);
                return Ok(Value::UNDEF);
            }
            if let Err((eno, msg)) = new_io.binmode_layer(rest_layer) {
                set_os_errno(vm, eno);
                let wmsg = format!("{} at {} line {}.\n", msg, vm.current_file(), vm.current_line());
                let _ = vm.emit_runtime_warning(wmsg);
                return Ok(Value::UNDEF);
            }
        } else {
            let trimmed_m = mode.trim();
            let default_layer = if trimmed_m.starts_with('>') || trimmed_m.starts_with("+>") {
                vm.current_frame_hint_str("open>").or_else(|| vm.open_out_layer.clone())
            } else if trimmed_m.starts_with('<') || trimmed_m.starts_with("+<") || trimmed_m.is_empty() {
                vm.current_frame_hint_str("open<").or_else(|| vm.open_in_layer.clone())
            } else {
                None
            };
            if let Some(dl) = default_layer {
                if let Some((eno, msg)) = ensure_perlio_layer_loaded(vm, &dl)? {
                    set_os_errno(vm, eno);
                    let wmsg = format!("{} at {} line {}.\n", msg, vm.current_file(), vm.current_line());
                    let _ = vm.emit_runtime_warning(wmsg);
                    return Ok(Value::UNDEF);
                }
                if let Err((eno, msg)) = new_io.binmode_layer(&dl) {
                    set_os_errno(vm, eno);
                    let wmsg = format!("{} at {} line {}.\n", msg, vm.current_file(), vm.current_line());
                    let _ = vm.emit_runtime_warning(wmsg);
                    return Ok(Value::UNDEF);
                }
            }
        }
        if let Some(existing_id) = resolve_io_id_ext(vm, args[0]) {
            let has_fd = matches!(vm.heap.get(existing_id), Some(HeapObj::Io(io)) if io.fileno().is_some_and(|fd| fd >= 0));
            if has_fd {
                let sysops = std::sync::Arc::clone(&vm.sysops);
                if let Some(HeapObj::Io(dst_io)) = vm.heap.get_mut(existing_id) {
                    if dst_io
                        .dup2_from_with(&mut new_io, &SysOpsIoHost(sysops.as_ref()))
                        .is_ok()
                    {
                        return Ok(Value::ONE);
                    }
                }
            }
        }
        let io_id = vm.heap.alloc_io(new_io);
        let res = store_fh_arg(vm, args[0], io_id);
        vm.heap.release_id(io_id);
        res?;
        return Ok(Value::ONE);
    }

    let mut pipe_child_pid: Option<u32> = None;
    let is_overloaded_target = !vm.overloads.is_empty() && vm.is_overloaded(target_val);
    let scalar_ref_cell = if !is_overloaded_target {
        target_val
            .as_ref_target(&vm.heap)
            .filter(|&id| matches!(vm.heap.get(id), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. })))
    } else {
        None
    };
    let mut io_obj = if let Some(cell_id) = scalar_ref_cell {
        if vm.in_inc_hook && !vm.has_inc("PerlIO/scalar.pm") {
            // Only recurse-croak if a hook precedes library directories in @INC (RT #75722 / io/perlio.t).
            let inc_id = vm.get_global_array(SymId::MAIN, SymId::INC);
            let first_is_hook = match vm.heap.get(inc_id) {
                Some(HeapObj::Array(arr)) => arr
                    .first()
                    .is_some_and(|v| v.as_ref_target(&vm.heap).is_some() || v.as_blessable_or_target(&vm.heap).is_some()),
                _ => false,
            };
            if first_is_hook {
                if target_owned {
                    vm.heap.release(target_val);
                }
                return Err(vm.err_at("Recursive call to Perl_load_module in PerlIO_find_layer"));
            }
        }
        if let Err(e) = crate::stdlib::require_module(vm, "PerlIO") {
            if target_owned {
                vm.heap.release(target_val);
            }
            return Err(e);
        }
        if let Err(e) = crate::stdlib::require_module(vm, "PerlIO::scalar") {
            if target_owned {
                vm.heap.release(target_val);
            }
            if e.starts_with("Can't locate ") || e.starts_with("Attempt to reload ") {
                let msg = format!(
                    "Unknown PerlIO layer \"scalar\" at {} line {}.\n",
                    vm.current_file(),
                    vm.current_line()
                );
                let _ = vm.emit_runtime_warning(msg);
                set_os_errno(vm, 22);
                return Ok(Value::UNDEF);
            }
            return Err(e);
        }
        // In-memory scalar reference: `open my $fh, '<', \$str` / `'>'` / `'+<'` / `'+>'` / `'+>>'`
        let read_cell_raw_checked = |vm: &Vm, cid: GcId| -> VmResult<Vec<u8>> {
            let cv = if matches!(vm.heap.get(cid), Some(HeapObj::ScalarCell(_))) {
                vm.heap.cell_get(cid)
            } else {
                vm.deref_lvalue_elem(Value::from_heap(cid))
            };
            if let Some(sid) = cv.as_heap() {
                if let Some(HeapObj::Str(s)) = vm.heap.get(sid) {
                    vm.check_str_budget(s.len())?;
                    vm.check_heap_budget_add(s.len())?;
                    return Ok(perl_str_to_raw_bytes(s, false));
                }
            }
            let cow = cv.to_perl_string(&vm.heap, &vm.interner);
            vm.check_str_budget(cow.len())?;
            vm.check_heap_budget_add(cow.len())?;
            Ok(perl_str_to_raw_bytes(&cow, false))
        };
        if matches!(base_mode, "+<" | "+>" | "+>>") {
            if base_mode == "+>" && vm.is_lvalue_slot_readonly(Value::from_heap(cell_id)) {
                if target_owned {
                    vm.heap.release(target_val);
                }
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            let init_bytes = if base_mode == "+>" {
                let empty = vm.heap.alloc_str(String::new());
                let wres = vm.write_lvalue_target(Value::from_heap(cell_id), empty);
                vm.heap.release(empty);
                if let Err(e) = wres {
                    if target_owned {
                        vm.heap.release(target_val);
                    }
                    return Err(e);
                }
                Vec::new()
            } else {
                match read_cell_raw_checked(vm, cell_id) {
                    Ok(b) => b,
                    Err(e) => {
                        if target_owned {
                            vm.heap.release(target_val);
                        }
                        return Err(e);
                    }
                }
            };
            let pos = if base_mode == "+>>" { init_bytes.len() as u64 } else { 0 };
            vm.heap.retain_id(cell_id);
            IoObj::from_in_memory_rw(init_bytes, pos, Some(cell_id))
        } else if base_mode.starts_with('>') {
            if base_mode == ">" && vm.is_lvalue_slot_readonly(Value::from_heap(cell_id)) {
                if target_owned {
                    vm.heap.release(target_val);
                }
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            let init_bytes = if base_mode == ">>" {
                match read_cell_raw_checked(vm, cell_id) {
                    Ok(b) => Some(b),
                    Err(e) => {
                        if target_owned {
                            vm.heap.release(target_val);
                        }
                        return Err(e);
                    }
                }
            } else {
                None
            };
            if base_mode == ">" {
                let empty = vm.heap.alloc_str(String::new());
                let wres = vm.write_lvalue_target(Value::from_heap(cell_id), empty);
                vm.heap.release(empty);
                if let Err(e) = wres {
                    if target_owned {
                        vm.heap.release(target_val);
                    }
                    return Err(e);
                }
            }
            vm.heap.retain_id(cell_id);
            let mut io = IoObj::from_in_memory_write(Some(cell_id));
            if let Some(bytes) = init_bytes {
                io.inner = IoInner::InMemoryWrite(bytes, Some(cell_id));
            }
            io
        } else {
            let bytes = match read_cell_raw_checked(vm, cell_id) {
                Ok(b) => b,
                Err(e) => {
                    if target_owned {
                        vm.heap.release(target_val);
                    }
                    return Err(e);
                }
            };
            IoObj::from_in_memory_read(bytes)
        }
    } else if args.len() >= 3 && !target_val.is_defined(&vm.heap) {
        // 3-arg `open my $fh, "+>"/"+<"/"+>>", undef` -> anonymous unlinked temporary file (0o600, O_EXCL)
        match vm.sysops.create_temp_file("perlrs_anon") {
            Ok((p, f)) => {
                let _ = vm.sysops.set_permissions(&p, 0o600);
                let _ = vm.sysops.remove_file(&p);
                IoObj::from_file(f, String::new(), base_mode.to_owned())
            }
            Err(e) => {
                set_os_errno(vm, e.errno());
                return Ok(Value::UNDEF);
            }
        }
    } else {
        let (target, t_ov) = match arg_to_pathname_tainted(vm, target_val) {
            Ok(pair) => pair,
            Err(e) => {
                if target_owned {
                    vm.heap.release(target_val);
                }
                return Err(e);
            }
        };
        spec_or_mode_tainted |= t_ov;
        if base_mode != "-|" && base_mode != "|-" && check_embedded_nul(vm, "open", "pathname", &target) {
            if target_owned {
                vm.heap.release(target_val);
            }
            return Ok(Value::UNDEF);
        }
        if base_mode == "-|" {
            if vm.taint_mode != 0 {
                if let Err(e) = check_taint_args(vm, &args[1..], "dependency in piped open")
                    .and_then(|()| vm.require_untainted(target_val, "dependency in piped open"))
                    .and_then(|()| {
                        if spec_or_mode_tainted {
                            vm.check_taint_op("dependency in piped open")
                        } else {
                            Ok(())
                        }
                    })
                {
                    if target_owned {
                        vm.heap.release(target_val);
                    }
                    return Err(e);
                }
                if let Err(e) = check_taint_env(vm) {
                    if target_owned {
                        vm.heap.release(target_val);
                    }
                    return Err(e);
                }
            }
            if args.len() <= 3 && target.trim().is_empty() {
                set_os_errno(vm, 22);
                if target_owned {
                    vm.heap.release(target_val);
                }
                return Ok(Value::UNDEF);
            }
            let env_overrides = vm.perl_env_overrides();
            let req = if args.len() > 3 {
                let mut rest = Vec::with_capacity(args.len() - 3);
                for &a in &args[3..] {
                    let (s, t) = match arg_to_pathname_tainted(vm, a) {
                        Ok(pair) => pair,
                        Err(e) => {
                            if target_owned {
                                vm.heap.release(target_val);
                            }
                            return Err(e);
                        }
                    };
                    if vm.taint_mode != 0 && t {
                        if target_owned {
                            vm.heap.release(target_val);
                        }
                        return Err(vm.check_taint_op("dependency in piped open").unwrap_err());
                    }
                    rest.push(s);
                }
                CommandSpawnRequest {
                    program: target.clone(),
                    args: rest,
                    cwd: None,
                    env_overrides,
                    stdin: StdioMode::Inherit,
                    stdout: StdioMode::Piped,
                    stderr: StdioMode::Inherit,
                }
            } else if let Some((prog, argv)) = parse_simple_pipe_cmd(&target, vm.sysops.as_ref()) {
                CommandSpawnRequest {
                    program: prog,
                    args: argv,
                    cwd: None,
                    env_overrides,
                    stdin: StdioMode::Inherit,
                    stdout: StdioMode::Piped,
                    stderr: StdioMode::Inherit,
                }
            } else {
                CommandSpawnRequest {
                    program: "sh".to_owned(),
                    args: vec!["-c".to_owned(), target.clone()],
                    cwd: None,
                    env_overrides,
                    stdin: StdioMode::Inherit,
                    stdout: StdioMode::Piped,
                    stderr: StdioMode::Inherit,
                }
            };
            vm.heap.flush_all_io();
            let mut child = match vm.sysops.command_spawn(req) {
                Ok(c) => c,
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    if target_owned {
                        vm.heap.release(target_val);
                    }
                    return Ok(Value::UNDEF);
                }
            };
            let mut io = IoObj::from_in_memory_read(Vec::new());
            pipe_child_pid = Some(child.id());
            let Some(stdout) = child.stdout.take() else {
                set_os_errno(vm, 5);
                if target_owned {
                    vm.heap.release(target_val);
                }
                return Ok(Value::UNDEF);
            };
            io.inner = IoInner::PipeRead(stdout, Some(child));
            io.name = target;
            io
        } else if base_mode == "|-" {
            if vm.taint_mode != 0 {
                if let Err(e) = check_taint_args(vm, &args[1..], "dependency in piped open")
                    .and_then(|()| vm.require_untainted(target_val, "dependency in piped open"))
                    .and_then(|()| {
                        if spec_or_mode_tainted {
                            vm.check_taint_op("dependency in piped open")
                        } else {
                            Ok(())
                        }
                    })
                {
                    if target_owned {
                        vm.heap.release(target_val);
                    }
                    return Err(e);
                }
                if let Err(e) = check_taint_env(vm) {
                    if target_owned {
                        vm.heap.release(target_val);
                    }
                    return Err(e);
                }
            }
            if args.len() <= 3 && target.trim().is_empty() {
                set_os_errno(vm, 22);
                if target_owned {
                    vm.heap.release(target_val);
                }
                return Ok(Value::UNDEF);
            }
            let env_overrides = vm.perl_env_overrides();
            let req = if args.len() > 3 {
                let mut rest = Vec::with_capacity(args.len() - 3);
                for &a in &args[3..] {
                    let (s, t) = match arg_to_pathname_tainted(vm, a) {
                        Ok(pair) => pair,
                        Err(e) => {
                            if target_owned {
                                vm.heap.release(target_val);
                            }
                            return Err(e);
                        }
                    };
                    if vm.taint_mode != 0 && t {
                        if target_owned {
                            vm.heap.release(target_val);
                        }
                        return Err(vm.check_taint_op("dependency in piped open").unwrap_err());
                    }
                    rest.push(s);
                }
                CommandSpawnRequest {
                    program: target.clone(),
                    args: rest,
                    cwd: None,
                    env_overrides,
                    stdin: StdioMode::Piped,
                    stdout: StdioMode::Inherit,
                    stderr: StdioMode::Inherit,
                }
            } else if let Some((prog, argv)) = parse_simple_pipe_cmd(&target, vm.sysops.as_ref()) {
                CommandSpawnRequest {
                    program: prog,
                    args: argv,
                    cwd: None,
                    env_overrides,
                    stdin: StdioMode::Piped,
                    stdout: StdioMode::Inherit,
                    stderr: StdioMode::Inherit,
                }
            } else {
                CommandSpawnRequest {
                    program: "sh".to_owned(),
                    args: vec!["-c".to_owned(), target.clone()],
                    cwd: None,
                    env_overrides,
                    stdin: StdioMode::Piped,
                    stdout: StdioMode::Inherit,
                    stderr: StdioMode::Inherit,
                }
            };
            vm.heap.flush_all_io();
            let mut child = match vm.sysops.command_spawn(req) {
                Ok(c) => c,
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    if target_owned {
                        vm.heap.release(target_val);
                    }
                    return Ok(Value::UNDEF);
                }
            };
            let mut io = IoObj::from_in_memory_write(None);
            pipe_child_pid = Some(child.id());
            let Some(stdin) = child.stdin.take() else {
                set_os_errno(vm, 5);
                if target_owned {
                    vm.heap.release(target_val);
                }
                return Ok(Value::UNDEF);
            };
            io.inner = IoInner::PipeWrite(stdin, Some(child));
            io.name = target;
            io
        } else {
            if vm.taint_mode != 0 && (base_mode.contains('>') || base_mode == "+<") {
                if let Err(e) = check_taint_args(vm, &args[1..], "dependency in open")
                    .and_then(|()| vm.require_untainted(target_val, "dependency in open"))
                    .and_then(|()| {
                        if spec_or_mode_tainted {
                            vm.check_taint_op("dependency in open")
                        } else {
                            Ok(())
                        }
                    })
                {
                    if target_owned {
                        vm.heap.release(target_val);
                    }
                    return Err(e);
                }
            }
            let opts = match base_mode {
                "<" => FileOpenOptions { read: true, ..Default::default() },
                ">" => FileOpenOptions { write: true, create: true, truncate: true, ..Default::default() },
                ">>" => FileOpenOptions { write: true, create: true, append: true, ..Default::default() },
                "+<" => FileOpenOptions { read: true, write: true, ..Default::default() },
                "+>" => FileOpenOptions { read: true, write: true, create: true, truncate: true, ..Default::default() },
                "+>>" => FileOpenOptions { read: true, write: true, create: true, append: true, ..Default::default() },
                _ => FileOpenOptions { read: true, ..Default::default() },
            };
            let file_res = vm.sysops.open_file(Path::new(&target), opts).map(|mut f| {
                if base_mode == ">>" {
                    let _ = std::io::Seek::seek(&mut f, std::io::SeekFrom::End(0));
                }
                f
            });
            match file_res {
                Ok(f) => IoObj::from_file(f, target, mode.clone()),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    if target_owned {
                        vm.heap.release(target_val);
                    }
                    return Ok(Value::UNDEF);
                }
            }
        }
    };
    if target_owned {
        vm.heap.release(target_val);
    }
    if let Some((_, rest_layer)) = mode.split_once(':') {
        if let Some((eno, msg)) = ensure_perlio_layer_loaded(vm, rest_layer)? {
            set_os_errno(vm, eno);
            let wmsg = format!("{} at {} line {}.\n", msg, vm.current_file(), vm.current_line());
            let _ = vm.emit_runtime_warning(wmsg);
            return Ok(Value::UNDEF);
        }
        if let Err((eno, msg)) = io_obj.binmode_layer(rest_layer) {
            set_os_errno(vm, eno);
            let wmsg = format!("{} at {} line {}.\n", msg, vm.current_file(), vm.current_line());
            let _ = vm.emit_runtime_warning(wmsg);
            return Ok(Value::UNDEF);
        }
    } else if base_mode == "<" || base_mode == "+<" || base_mode == "-|" {
        if let Some(dl) = vm.current_frame_hint_str("open<").or_else(|| vm.open_in_layer.clone()) {
            if let Some((eno, msg)) = ensure_perlio_layer_loaded(vm, &dl)? {
                set_os_errno(vm, eno);
                let wmsg = format!("{} at {} line {}.\n", msg, vm.current_file(), vm.current_line());
                let _ = vm.emit_runtime_warning(wmsg);
                return Ok(Value::UNDEF);
            }
            if let Err((eno, msg)) = io_obj.binmode_layer(&dl) {
                set_os_errno(vm, eno);
                let wmsg = format!("{} at {} line {}.\n", msg, vm.current_file(), vm.current_line());
                let _ = vm.emit_runtime_warning(wmsg);
                return Ok(Value::UNDEF);
            }
        } else if (vm.unicode_flags & 8) != 0 {
            if vm.current_file() == vm.main_file_name {
                io_obj.utf8_layer = true;
            } else {
                io_obj.binmode = true;
            }
        }
    } else if base_mode == ">" || base_mode == ">>" || base_mode == "+>" || base_mode == "+>>" || base_mode == "|-" {
        if let Some(dl) = vm.current_frame_hint_str("open>").or_else(|| vm.open_out_layer.clone()) {
            if let Some((eno, msg)) = ensure_perlio_layer_loaded(vm, &dl)? {
                set_os_errno(vm, eno);
                let wmsg = format!("{} at {} line {}.\n", msg, vm.current_file(), vm.current_line());
                let _ = vm.emit_runtime_warning(wmsg);
                return Ok(Value::UNDEF);
            }
            if let Err((eno, msg)) = io_obj.binmode_layer(&dl) {
                set_os_errno(vm, eno);
                let wmsg = format!("{} at {} line {}.\n", msg, vm.current_file(), vm.current_line());
                let _ = vm.emit_runtime_warning(wmsg);
                return Ok(Value::UNDEF);
            }
        } else if (vm.unicode_flags & 16) != 0 {
            if vm.current_file() == vm.main_file_name {
                io_obj.utf8_layer = true;
            }
        }
    }

    if let Some(fd) = io_obj.fileno() {
        if fd > 2 {
            let max_fd = vm.get_system_fd_max();
            let _ = vm.sysops.set_cloexec(fd, fd > max_fd);
        }
    }
    let io_id = vm.heap.alloc_io(io_obj);
    let res = store_fh_arg(vm, args[0], io_id);
    vm.heap.release_id(io_id);
    res?;
    if let Some(pid) = pipe_child_pid {
        Ok(Value::from_i64(pid as i64, &mut vm.heap))
    } else {
        Ok(Value::ONE)
    }
}

#[inline(never)]
fn is_underscore_handle(vm: &Vm, v: Value) -> bool {
    if let Some((b, l)) = v.as_small_str() {
        return l == 1 && b[0] == b'_';
    }
    if let Some(id) = v.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::Glob(g)) => return g.name == SymId::UNDERSCORE,
            Some(HeapObj::Ref(tid)) => {
                if let Some(HeapObj::Glob(g)) = vm.heap.get(*tid) {
                    return g.name == SymId::UNDERSCORE;
                }
            }
            Some(HeapObj::ScalarCell(inner)) => return is_underscore_handle(vm, *inner),
            _ => {}
        }
    }
    false
}

#[inline(never)]
fn is_explicit_fh_arg(vm: &Vm, v: Value) -> bool {
    let Some(id) = v.as_heap() else {
        return false;
    };
    match vm.heap.get(id) {
        Some(HeapObj::Io(_) | HeapObj::Glob(_)) => true,
        Some(HeapObj::Ref(tid) | HeapObj::WeakRef(tid, _)) => {
            matches!(vm.heap.get(*tid), Some(HeapObj::Io(_) | HeapObj::Glob(_)))
        }
        Some(HeapObj::ScalarCell(inner)) => is_explicit_fh_arg(vm, *inner),
        _ => false,
    }
}

#[inline(never)]
fn is_unopened_bareword_fh(name: &str) -> bool {
    if name.is_empty() || name.contains('/') || name.contains('.') || name.contains('\0') {
        return false;
    }
    let bytes = name.as_bytes();
    bytes[0].is_ascii_uppercase()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

#[inline(never)]
fn stat_metadata_to_fields(m: &fs::Metadata) -> [i64; 13] {
    #[cfg(unix)]
    {
        [
            m.dev() as i64,
            m.ino() as i64,
            m.mode() as i64,
            m.nlink() as i64,
            m.uid() as i64,
            m.gid() as i64,
            m.rdev() as i64,
            m.size() as i64,
            m.atime(),
            m.mtime(),
            m.ctime(),
            m.blksize() as i64,
            m.blocks() as i64,
        ]
    }
    #[cfg(not(unix))]
    {
        let sys_to_epoch = |res: std::io::Result<std::time::SystemTime>| -> i64 {
            match res {
                Ok(t) => match t.duration_since(std::time::UNIX_EPOCH) {
                    Ok(d) => d.as_secs() as i64,
                    Err(e) => -(e.duration().as_secs() as i64),
                },
                Err(_) => 0,
            }
        };
        let readonly = m.permissions().readonly();
        let mode = if m.is_dir() {
            if readonly { 0o040555 } else { 0o040755 }
        } else if readonly {
            0o100444
        } else {
            0o100644
        };
        let atime = sys_to_epoch(m.accessed());
        let mtime = sys_to_epoch(m.modified());
        let ctime = sys_to_epoch(m.created());
        [
            0i64,
            0,
            mode,
            1,
            0,
            0,
            0,
            m.len() as i64,
            atime,
            mtime,
            ctime,
            4096,
            (m.len() as i64 + 511) / 512,
        ]
    }
}

enum StatOutcome {
    Ok {
        fields: [i64; 13],
        path: Option<String>,
        io_id: Option<GcId>,
    },
    Croak(String),
    Err(i32),
}

#[inline(never)]
fn warn_wide_char_in_print(vm: &mut Vm, fh_val: Option<Value>, text: &str) {
    if text.is_ascii() || !text.chars().any(|c| (c as u32) > 0xFF) {
        return;
    }
    if (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::UTF8_OFF) != 0 {
        return;
    }
    let io_id = fh_val
        .and_then(|f| resolve_io_id_ext(vm, f))
        .or(vm.selected_fh)
        .or_else(|| vm.get_std_io(SymId::STDOUT));
    let utf8_layer = io_id
        .and_then(|id| match vm.heap.get(id) {
            Some(HeapObj::Io(io)) => Some(io.utf8_layer),
            _ => None,
        })
        .unwrap_or(false);
    let is_std_utf8 = (io_id.is_some()
        && io_id == vm.get_std_io(SymId::STDOUT)
        && (vm.unicode_flags & 2) != 0)
        || (io_id.is_some()
            && io_id == vm.get_std_io(SymId::STDERR)
            && (vm.unicode_flags & 4) != 0);
    if !utf8_layer && !is_std_utf8 {
        let msg = vm.err_at_cur("Wide character in print");
        let saved_list = std::mem::take(&mut vm.list_buf);
        let saved_lw = vm.list_written;
        let _ = vm.emit_runtime_warning(msg);
        vm.list_buf = saved_list;
        vm.list_written = saved_lw;
    }
}

#[cold]
#[inline(never)]
fn vivify_unopened_tell_fh(vm: &mut Vm, fh: Value) -> VmResult<()> {
    let target = if let Some(id) = fh.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::Glob(g)) => Some((g.package, g.name, vm.interner.resolve(g.name).to_owned())),
            Some(HeapObj::Ref(tid)) => match vm.heap.get(*tid) {
                Some(HeapObj::Glob(g)) => Some((g.package, g.name, vm.interner.resolve(g.name).to_owned())),
                _ => None,
            },
            _ => None,
        }
    } else {
        None
    };
    let (pkg, sym, disp) = if let Some(t) = target {
        t
    } else {
        let s = fh.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if s.is_empty() {
            return Ok(());
        }
        let (p, n) = split_pkg_sym(vm, &s);
        let d = vm.interner.resolve(n).to_owned();
        (p, n, d)
    };
    vm.check_stash_new_glob_allowed(pkg, sym)?;
    let mut closed_io = IoObj::from_in_memory_read(Vec::new());
    let _ = closed_io.close_io();
    let io_id = vm.heap.alloc_io(closed_io);
    vm.set_glob_io(pkg, sym, io_id);
    vm.heap.release_id(io_id);
    let warn_on = vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap)
        || (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::IO) != 0;
    if warn_on {
        let w = vm.err_at_cur_parts("tell() on unopened filehandle ", &disp, "");
        let saved_list = std::mem::take(&mut vm.list_buf);
        let saved_lw = vm.list_written;
        let _ = vm.emit_runtime_warning(w);
        vm.list_buf = saved_list;
        vm.list_written = saved_lw;
    }
    Ok(())
}

#[inline(never)]
fn call_tied_print(vm: &mut Vm, tie_obj: Value, add_nl: bool, args: &[Value]) -> VmResult<Value> {
    let saved_ors = if add_nl {
        let old = vm.get_global_scalar(SymId::MAIN, SymId::ORS);
        vm.heap.retain(old);
        let nl = Value::from_small_str("\n").unwrap_or(Value::UNDEF);
        vm.set_global_scalar(SymId::MAIN, SymId::ORS, nl);
        Some(old)
    } else {
        None
    };
    let res = if args.is_empty() {
        let (u, u_owned) = read_underscore_maybe_tied(vm)?;
        let r = call_tied_method_opt(vm, tie_obj, SymId::PRINT_METHOD, &[u], Context::Scalar);
        if u_owned {
            vm.heap.release(u);
        }
        r
    } else {
        call_tied_method_opt(vm, tie_obj, SymId::PRINT_METHOD, args, Context::Scalar)
    };
    if let Some(old) = saved_ors {
        vm.set_global_scalar(SymId::MAIN, SymId::ORS, old);
        vm.heap.release(old);
    }
    match res {
        Some(r) => r,
        None => Ok(Value::ONE),
    }
}

#[cold]
#[inline(never)]
fn call_tied_syswrite(vm: &mut Vm, tie_obj: Value, args: &[Value]) -> VmResult<Value> {
    let write_sym = vm.interner.intern("WRITE");
    let sv = read_scalar_arg(vm, args[1]);
    let mut extra = Vec::with_capacity(3);
    extra.push(sv);
    let mut alloc_len: Option<Value> = None;
    if args.len() >= 3 {
        extra.push(args[2]);
        if args.len() >= 4 {
            extra.push(args[3]);
        }
    } else {
        let s = sv.to_perl_string(&vm.heap, &vm.interner);
        let blen = perl_str_to_raw_bytes(&s, crate::stdlib::is_utf8_flagged(vm, sv)).len() as i64;
        let lv = Value::from_i64(blen, &mut vm.heap);
        alloc_len = Some(lv);
        extra.push(lv);
    }
    let res = call_tied_method_opt(vm, tie_obj, write_sym, &extra, Context::Scalar);
    if let Some(lv) = alloc_len {
        vm.heap.release(lv);
    }
    match res {
        Some(r) => r,
        None => Ok(Value::UNDEF),
    }
}

#[inline(never)]
fn count_tied_inner_refs(vm: &Vm, obj: Value) -> usize {
    let Some(obj_id) = obj.as_heap() else {
        return 0;
    };
    let mut extra = vm.heap.rc_of(obj_id).saturating_sub(1);
    let inner_id = match vm.heap.get(obj_id) {
        Some(HeapObj::ScalarCell(inner)) => {
            if let Some(iid) = inner.as_heap() {
                extra = extra.saturating_add(vm.heap.rc_of(iid).saturating_sub(1));
                Some(iid)
            } else {
                None
            }
        }
        _ => Some(obj_id),
    };
    if let Some(iid) = inner_id {
        if let Some(HeapObj::Ref(tid)) = vm.heap.get(iid) {
            extra = extra.saturating_add(vm.heap.rc_of(*tid).saturating_sub(1));
        }
    }
    extra as usize
}

#[cold]
#[inline(never)]
fn is_untie_warning_enabled(vm: &Vm) -> bool {
    let wflag = vm
        .get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG)
        .is_truthy(&vm.heap);
    if let Some(wb_s) = vm.current_frame_hint_str("__perlrs_warn_bits") {
        // Perl 5.34.1 `warnings.pm`: `untie` offset = 86 (byte 10, bit 6 = 0x40).
        let b10 = wb_s.chars().nth(10).map_or(0u8, |c| c as u8);
        return (b10 & 0x40) != 0;
    }
    let Some(wsym) = vm.interner.get("warnings") else {
        return wflag;
    };
    let classify = |b: &crate::bytecode::CompiledSub| -> Option<bool> {
        for op in &b.ops {
            if let crate::bytecode::Op::UseModule {
                negated,
                mod_sym,
                has_args,
            } = *op
            {
                if mod_sym == wsym {
                    if !has_args
                        || b.const_strs
                            .iter()
                            .any(|s| matches!(s.as_str(), "untie" | "all"))
                    {
                        return Some(!negated);
                    }
                }
            }
        }
        None
    };
    let (func_id, _) = vm.current_callsite_key();
    let Some(sub) = vm.subs.get(func_id as usize) else {
        return wflag;
    };
    if sub.hint_ranges.len() <= 1 {
        let cur_line = vm.current_line();
        let mut state: Option<bool> = None;
        for b in &vm.subs {
            if b.id > sub.id && b.file == sub.file {
                let bline = b.lines.iter().copied().find(|&l| l > 0).unwrap_or(0);
                if bline <= cur_line {
                    if let Some(st) = classify(b) {
                        state = Some(st);
                    }
                }
            }
        }
        return state.unwrap_or(wflag);
    }
    eval_hint_pragma_at_callsite(vm, wflag, classify)
}

#[cold]
#[inline(never)]
fn warn_untie_inner_refs(vm: &mut Vm, inner_refs: usize) {
    if is_untie_warning_enabled(vm) {
        let msg = format!(
            "untie attempted while {} inner references still exist at {} line {}.\n",
            inner_refs,
            vm.current_file(),
            vm.current_line()
        );
        let _ = vm.emit_runtime_warning(msg);
    }
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
#[cold]
#[inline(never)]
fn sync_std_fds_for_exec(vm: &Vm) {
    let syms = [SymId::STDIN, SymId::STDOUT, SymId::STDERR];
    let mut srcs = [-1i32; 3];
    for (target_fd, &sym) in syms.iter().enumerate() {
        if let Some(io_id) = vm.get_std_io(sym) {
            if let Some(HeapObj::Io(io)) = vm.heap.get(io_id) {
                if let Some(fd) = io.fileno() {
                    if fd >= 0 && fd != target_fd as i32 {
                        srcs[target_fd] = fd;
                    }
                }
            }
        }
    }
    // Avoid clobbering a source fd in 0..3 that is still needed for a later target_fd.
    let mut temp_fds = [-1i32; 3];
    for i in 0..3 {
        let s = srcs[i];
        if s >= 0 && s < 3 && (s as usize) > i {
            if let Ok(d) = vm.sysops.dup(s) {
                srcs[i] = d;
                temp_fds[i] = d;
            }
        }
    }
    for (target_fd, &src_fd) in srcs.iter().enumerate() {
        if src_fd >= 0 {
            let _ = vm.sysops.dup2(src_fd, target_fd as i32);
        }
    }
    for &tfd in &temp_fds {
        if tfd >= 0 {
            let _ = vm.sysops.close_fd(tfd);
        }
    }
}

#[inline(never)]
fn ensure_basetime_init(vm: &mut Vm) {
    let basetime_sym = vm.interner.intern("^T");
    let bt_val = vm.get_global_scalar(SymId::MAIN, basetime_sym);
    if !bt_val.is_defined(&vm.heap) {
        let secs = crate::platform::unix_time_secs();
        vm.set_global_scalar(SymId::MAIN, basetime_sym, Value::from_i48_unchecked(secs));
    }
}

#[cold]
#[inline(never)]
fn warn_substr_ref_lvalue(vm: &mut Vm) {
    let wmask = vm.caller_warnings_mask(0);
    if (wmask & crate::bytecode::warn_flags::MISC) != 0
        || vm
            .get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG)
            .is_truthy(&vm.heap)
    {
        let msg = vm.err_at("Attempt to use reference as lvalue in substr");
        let _ = vm.emit_runtime_warning(msg);
    }
}

#[cold]
#[inline(never)]
fn pop_perl_char_cold(s: &mut String) -> Option<String> {
    if s.ends_with(EXT_UTF8_SUFFIX) {
        let without_end = &s[..s.len() - EXT_UTF8_SUFFIX.len_utf8()];
        if let Some(start) = without_end.rfind(EXT_UTF8_PREFIX) {
            if let Some((_, byte_len)) = parse_ext_utf8_sentinel(&s[start..]) {
                if start + byte_len == s.len() {
                    let popped = s.split_off(start);
                    return Some(popped);
                }
            }
        }
    }
    s.pop().map(|c| c.to_string())
}

#[inline(never)]
fn chomp_one_slot_cold(vm: &mut Vm, slot: Value, irs: &str, any_tainted: &mut bool) -> VmResult<i64> {
    if vm.is_lvalue_slot_readonly(slot) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let (inner, owned) = read_lvalue_arg_maybe_tied(vm, slot)?;
    let mut was_tainted = vm.taint_mode != 0 && vm.is_value_tainted(inner);
    let mut was_utf8 = crate::stdlib::is_utf8_flagged(vm, inner);
    let mut s = if !vm.overloads.is_empty() && vm.is_overloaded(inner) {
        if let Some(res) = vm.call_unary_overload(inner, "\"\"") {
            let rv = match res {
                Ok(v) => v,
                Err(e) => {
                    if owned {
                        vm.heap.release(inner);
                    }
                    return Err(e);
                }
            };
            was_tainted |= vm.taint_mode != 0 && vm.is_value_tainted(rv);
            was_utf8 = crate::stdlib::is_utf8_flagged(vm, rv);
            let out = rv.to_perl_string(&vm.heap, &vm.interner).into_owned();
            vm.heap.release(rv);
            out
        } else {
            inner.to_perl_string(&vm.heap, &vm.interner).into_owned()
        }
    } else {
        inner.to_perl_string(&vm.heap, &vm.interner).into_owned()
    };
    *any_tainted |= was_tainted;
    if owned {
        vm.heap.release(inner);
    }
    let r = chomp_string_in_place(&mut s, irs);
    if r > 0 {
        let mut nv = if was_utf8 {
            let sid = vm.heap.alloc(HeapObj::Str(s));
            let v = Value::from_heap(sid);
            crate::stdlib::mark_utf8_str_val(vm, v);
            v
        } else {
            vm.heap.alloc_str(s)
        };
        if was_tainted {
            let tv = vm.taint_value(nv);
            vm.heap.release(nv);
            nv = tv;
        }
        let wres = vm.write_lvalue_target(slot, nv);
        vm.heap.release(nv);
        wres?;
    }
    Ok(r)
}

#[cold]
#[inline(never)]
fn chomp_array_cold(vm: &mut Vm, id: GcId, irs: &str, any_tainted: &mut bool) -> VmResult<i64> {
    let mut total = 0i64;
    if let Some(tie_obj) = vm.tied_arrays.get_live(id, &vm.heap) {
        let len = call_tied_method_opt(vm, tie_obj, SymId::FETCHSIZE, &[], Context::Scalar)
            .transpose()?
            .map(|v| {
                let n = v.to_i64(&vm.heap);
                vm.heap.release(v);
                n.max(0) as usize
            })
            .unwrap_or(0);
        if len > 0
            && (vm.is_readonly(id)
                || vm.is_readonly_match_array(id)
                || crate::stdlib::shared_is_readonly(vm, id))
        {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        for idx in 0..len {
            let iv = Value::from_i48_unchecked(idx as i64);
            let el = call_tied_method_opt(vm, tie_obj, SymId::FETCH, &[iv], Context::Scalar)
                .transpose()?
                .unwrap_or(Value::UNDEF);
            let (mut s, ov_tainted) = if !vm.overloads.is_empty() && vm.is_overloaded(el) {
                vm.overload_to_perl_string_tainted_cold(el)?
            } else {
                (el.to_perl_string(&vm.heap, &vm.interner).into_owned(), false)
            };
            let was_utf8 = crate::stdlib::is_utf8_flagged(vm, el);
            let was_tainted = (vm.taint_mode != 0 && vm.is_value_tainted(el)) || ov_tainted;
            *any_tainted |= was_tainted;
            vm.heap.release(el);
            let r = chomp_string_in_place(&mut s, irs);
            if r > 0 {
                total += r;
                let mut nv = vm.heap.alloc_str(s);
                if was_utf8 {
                    crate::stdlib::mark_utf8_str_val(vm, nv);
                }
                if was_tainted {
                    let tv = vm.taint_value(nv);
                    vm.heap.release(nv);
                    nv = tv;
                }
                if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::STORE, &[iv, nv], Context::Void) {
                    let rv = res?;
                    vm.heap.release(rv);
                }
                vm.heap.release(nv);
            }
        }
        return Ok(total);
    }
    let elems: Vec<Value> = match vm.heap.get(id) {
        Some(HeapObj::Array(arr)) => arr.clone(),
        _ => return Ok(0),
    };
    if !elems.is_empty() && vm.is_readonly(id) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let mut new_elems: Vec<Value> = Vec::with_capacity(elems.len());
    for (idx, el) in elems.into_iter().enumerate() {
        if vm.is_readonly_array_elem(id, idx) {
            for nv in new_elems {
                if nv.is_heap() {
                    vm.heap.release(nv);
                }
            }
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        if let Some(eid) = el.as_heap() {
            if matches!(vm.heap.get(eid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. })) {
                total += chomp_one_slot_cold(vm, el, irs, any_tainted)?;
                vm.heap.retain(el);
                new_elems.push(el);
                continue;
            }
        }
        let was_utf8 = crate::stdlib::is_utf8_flagged(vm, el);
        let (mut s, ov_tainted) = if !vm.overloads.is_empty() && vm.is_overloaded(el) {
            vm.overload_to_perl_string_tainted_cold(el)?
        } else {
            (el.to_perl_string(&vm.heap, &vm.interner).into_owned(), false)
        };
        let was_tainted = (vm.taint_mode != 0 && vm.is_value_tainted(el)) || ov_tainted;
        *any_tainted |= was_tainted;
        let r = chomp_string_in_place(&mut s, irs);
        if r > 0 {
            total += r;
            let mut nv = if was_utf8 {
                let sid = vm.heap.alloc(HeapObj::Str(s));
                let v = Value::from_heap(sid);
                crate::stdlib::mark_utf8_str_val(vm, v);
                v
            } else {
                vm.heap.alloc_str(s)
            };
            if was_tainted {
                let tv = vm.taint_value(nv);
                vm.heap.release(nv);
                nv = tv;
            }
            new_elems.push(nv);
        } else {
            vm.heap.retain(el);
            new_elems.push(el);
        }
    }
    if let Some(HeapObj::Array(ref mut arr)) = vm.heap.get_mut(id) {
        let old = std::mem::replace(arr, new_elems);
        for ov in old {
            if ov.is_heap() {
                vm.heap.release(ov);
            }
        }
    } else {
        for nv in new_elems {
            if nv.is_heap() {
                vm.heap.release(nv);
            }
        }
    }
    Ok(total)
}

#[cold]
#[inline(never)]
fn chomp_hash_cold(vm: &mut Vm, id: GcId, irs: &str, any_tainted: &mut bool) -> VmResult<i64> {
    let mut total = 0i64;
    if let Some(tie_obj) = vm.tied_hashes.get_live(id, &vm.heap) {
        let mut key = match call_tied_method_opt(vm, tie_obj, SymId::FIRSTKEY, &[], Context::Scalar) {
            Some(r) => r?,
            None => Value::UNDEF,
        };
        while key.is_defined(&vm.heap) {
            let ks = key.to_perl_string(&vm.heap, &vm.interner).into_owned();
            if let Err(e) = vm.check_hash_write_allowed(id, &ks) {
                vm.heap.release(key);
                return Err(e);
            }
            let val = call_tied_method_opt(vm, tie_obj, SymId::FETCH, &[key], Context::Scalar)
                .transpose()?
                .unwrap_or(Value::UNDEF);
            let was_utf8 = crate::stdlib::is_utf8_flagged(vm, val);
            let (mut s, ov_tainted) = if !vm.overloads.is_empty() && vm.is_overloaded(val) {
                vm.overload_to_perl_string_tainted_cold(val)?
            } else {
                (val.to_perl_string(&vm.heap, &vm.interner).into_owned(), false)
            };
            let was_tainted = (vm.taint_mode != 0 && vm.is_value_tainted(val)) || ov_tainted;
            *any_tainted |= was_tainted;
            vm.heap.release(val);
            let r = chomp_string_in_place(&mut s, irs);
            if r > 0 {
                total += r;
                let mut nv = vm.heap.alloc_str(s);
                if was_utf8 {
                    crate::stdlib::mark_utf8_str_val(vm, nv);
                }
                if was_tainted {
                    let tv = vm.taint_value(nv);
                    vm.heap.release(nv);
                    nv = tv;
                }
                if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::STORE, &[key, nv], Context::Void) {
                    let rv = res?;
                    vm.heap.release(rv);
                }
                vm.heap.release(nv);
            }
            let next = match call_tied_method_opt(vm, tie_obj, SymId::NEXTKEY, &[key], Context::Scalar) {
                Some(r) => r?,
                None => Value::UNDEF,
            };
            vm.heap.release(key);
            key = next;
        }
        return Ok(total);
    }
    let pairs: Vec<(String, Value)> = match vm.heap.get(id) {
        Some(HeapObj::Hash(h)) => h.entries_vec(),
        _ => return Ok(0),
    };
    for (k, v) in pairs {
        if vm.is_readonly(id) || vm.is_readonly_hash_key(id, &k) {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        if let Some(vid) = v.as_heap() {
            if matches!(vm.heap.get(vid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. })) {
                total += chomp_one_slot_cold(vm, v, irs, any_tainted)?;
                continue;
            }
        }
        let was_utf8 = crate::stdlib::is_utf8_flagged(vm, v);
        let (mut s, ov_tainted) = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
            vm.overload_to_perl_string_tainted_cold(v)?
        } else {
            (v.to_perl_string(&vm.heap, &vm.interner).into_owned(), false)
        };
        let was_tainted = (vm.taint_mode != 0 && vm.is_value_tainted(v)) || ov_tainted;
        *any_tainted |= was_tainted;
        let r = chomp_string_in_place(&mut s, irs);
        if r > 0 {
            total += r;
            let mut nv = if was_utf8 {
                let sid = vm.heap.alloc(HeapObj::Str(s));
                let val = Value::from_heap(sid);
                crate::stdlib::mark_utf8_str_val(vm, val);
                val
            } else {
                vm.heap.alloc_str(s)
            };
            if was_tainted {
                let tv = vm.taint_value(nv);
                vm.heap.release(nv);
                nv = tv;
            }
            if let Some(HeapObj::Hash(ref mut hm)) = vm.heap.get_mut(id) {
                if let Some(old) = hm.insert(k, nv) {
                    if old.is_heap() {
                        vm.heap.release(old);
                    }
                }
            } else {
                vm.heap.release(nv);
            }
        }
    }
    Ok(total)
}

#[inline(never)]
fn builtin_chomp_impl(vm: &mut Vm, args: &[Value], irs: &str, any_tainted: &mut bool) -> VmResult<i64> {
    let mut total = 0i64;
    if args.is_empty() {
        let us_cell = vm
            .stashes
            .get(&(SymId::MAIN, SymId::UNDERSCORE))
            .and_then(|&gid| match vm.heap.get(gid) {
                Some(HeapObj::Glob(g)) => g.scalar,
                _ => None,
            });
        if let Some(cid) = us_cell {
            return chomp_one_slot_cold(vm, Value::from_heap(cid), irs, any_tainted);
        }
        let u = vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
        let (mut s, ov_tainted) = if !vm.overloads.is_empty() && vm.is_overloaded(u) {
            vm.overload_to_perl_string_tainted_cold(u)?
        } else {
            (u.to_perl_string(&vm.heap, &vm.interner).into_owned(), false)
        };
        let was_tainted = (vm.taint_mode != 0 && vm.is_value_tainted(u)) || ov_tainted;
        *any_tainted |= was_tainted;
        let r = chomp_string_in_place(&mut s, irs);
        if r > 0 {
            total += r;
            let mut nv = vm.heap.alloc_str(s);
            if was_tainted {
                let tv = vm.taint_value(nv);
                vm.heap.release(nv);
                nv = tv;
            }
            vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, nv);
            vm.heap.release(nv);
        }
        return Ok(total);
    }
    for &a in args {
        if let Some(id) = a.as_heap() {
            match vm.heap.get(id) {
                Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }) => {
                    total += chomp_one_slot_cold(vm, a, irs, any_tainted)?;
                }
                Some(HeapObj::Array(_)) => {
                    total += chomp_array_cold(vm, id, irs, any_tainted)?;
                }
                Some(HeapObj::Hash(_)) => {
                    total += chomp_hash_cold(vm, id, irs, any_tainted)?;
                }
                Some(HeapObj::Ref(tid) | HeapObj::WeakRef(tid, _)) => {
                    let tid = *tid;
                    match vm.heap.get(tid) {
                        Some(HeapObj::Array(_)) => total += chomp_array_cold(vm, tid, irs, any_tainted)?,
                        Some(HeapObj::Hash(_)) => total += chomp_hash_cold(vm, tid, irs, any_tainted)?,
                        _ => {}
                    }
                }
                Some(HeapObj::Str(_)) => {
                    *any_tainted |= vm.taint_mode != 0 && vm.is_value_tainted(a);
                    if vm.heap.rc_of(id) == 1 {
                        let mut r = 0;
                        let caps = if let Some(HeapObj::Str(ref mut s)) = vm.heap.get_mut(id) {
                            let oc = s.capacity();
                            r = chomp_string_in_place(s, irs);
                            Some((oc, s.capacity()))
                        } else {
                            None
                        };
                        if let Some((oc, nc)) = caps {
                            vm.heap.update_str_bytes(oc, nc);
                        }
                        total += r;
                    }
                }
                _ => {}
            }
        }
    }
    Ok(total)
}

#[cold]
#[inline(never)]
fn chop_one_slot_cold(vm: &mut Vm, slot: Value, last_ch: &mut String, last_tainted: &mut bool) -> VmResult<()> {
    if vm.is_lvalue_slot_readonly(slot) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let is_tied = slot.as_heap().is_some_and(|id| match vm.heap.get(id) {
        Some(HeapObj::ScalarCell(_)) => vm.get_tied_scalar(id).is_some(),
        Some(HeapObj::LvalueElem { container, is_hash, .. }) => {
            if *is_hash {
                vm.tied_hashes.contains_live(*container, &vm.heap)
            } else {
                vm.tied_arrays.contains_live(*container, &vm.heap)
                    || vm.tied_scalars.contains_live(*container, &vm.heap)
            }
        }
        _ => false,
    });
    let (inner, owned) = read_lvalue_arg_maybe_tied(vm, slot)?;
    let mut was_tainted = vm.taint_mode != 0 && vm.is_value_tainted(inner);
    let mut was_utf8 = crate::stdlib::is_utf8_flagged(vm, inner);
    let mut s = if !vm.overloads.is_empty() && vm.is_overloaded(inner) {
        if let Some(res) = vm.call_unary_overload(inner, "\"\"") {
            let rv = match res {
                Ok(v) => v,
                Err(e) => {
                    if owned {
                        vm.heap.release(inner);
                    }
                    return Err(e);
                }
            };
            was_tainted |= vm.taint_mode != 0 && vm.is_value_tainted(rv);
            was_utf8 = crate::stdlib::is_utf8_flagged(vm, rv);
            let out = rv.to_perl_string(&vm.heap, &vm.interner).into_owned();
            vm.heap.release(rv);
            out
        } else {
            inner.to_perl_string(&vm.heap, &vm.interner).into_owned()
        }
    } else {
        inner.to_perl_string(&vm.heap, &vm.interner).into_owned()
    };
    if owned {
        vm.heap.release(inner);
    }
    if let Some(c) = pop_perl_char_cold(&mut s) {
        *last_ch = c;
        *last_tainted |= was_tainted;
        let mut nv = if was_utf8 {
            let sid = vm.heap.alloc(HeapObj::Str(s));
            let v = Value::from_heap(sid);
            crate::stdlib::mark_utf8_str_val(vm, v);
            v
        } else {
            vm.heap.alloc_str(s)
        };
        if was_tainted {
            let tv = vm.taint_value(nv);
            vm.heap.release(nv);
            nv = tv;
        }
        let wres = vm.write_lvalue_target(slot, nv);
        vm.heap.release(nv);
        wres?;
    } else {
        last_ch.clear();
        *last_tainted |= was_tainted;
        if is_tied {
            let mut nv = vm.heap.alloc_str(String::new());
            if was_tainted {
                let tv = vm.taint_value(nv);
                vm.heap.release(nv);
                nv = tv;
            }
            let wres = vm.write_lvalue_target(slot, nv);
            vm.heap.release(nv);
            wres?;
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn chop_array_cold(vm: &mut Vm, id: GcId, last_ch: &mut String, last_tainted: &mut bool) -> VmResult<()> {
    if let Some(tie_obj) = vm.tied_arrays.get_live(id, &vm.heap) {
        let len = call_tied_method_opt(vm, tie_obj, SymId::FETCHSIZE, &[], Context::Scalar)
            .transpose()?
            .map(|v| {
                let n = v.to_i64(&vm.heap);
                vm.heap.release(v);
                n.max(0) as usize
            })
            .unwrap_or(0);
        if len > 0
            && (vm.is_readonly(id)
                || vm.is_readonly_match_array(id)
                || crate::stdlib::shared_is_readonly(vm, id))
        {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        for idx in 0..len {
            let iv = Value::from_i48_unchecked(idx as i64);
            let el = call_tied_method_opt(vm, tie_obj, SymId::FETCH, &[iv], Context::Scalar)
                .transpose()?
                .unwrap_or(Value::UNDEF);
            let was_utf8 = crate::stdlib::is_utf8_flagged(vm, el);
            let (mut s, ov_tainted) = if !vm.overloads.is_empty() && vm.is_overloaded(el) {
                vm.overload_to_perl_string_tainted_cold(el)?
            } else {
                (el.to_perl_string(&vm.heap, &vm.interner).into_owned(), false)
            };
            let was_tainted = (vm.taint_mode != 0 && vm.is_value_tainted(el)) || ov_tainted;
            vm.heap.release(el);
            if let Some(c) = pop_perl_char_cold(&mut s) {
                *last_ch = c;
            } else {
                last_ch.clear();
            }
            *last_tainted |= was_tainted;
            let mut nv = vm.heap.alloc_str(s);
            if was_utf8 {
                crate::stdlib::mark_utf8_str_val(vm, nv);
            }
            if was_tainted {
                let tv = vm.taint_value(nv);
                vm.heap.release(nv);
                nv = tv;
            }
            if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::STORE, &[iv, nv], Context::Void) {
                let rv = res?;
                vm.heap.release(rv);
            }
            vm.heap.release(nv);
        }
        return Ok(());
    }
    let elems: Vec<Value> = match vm.heap.get(id) {
        Some(HeapObj::Array(arr)) => arr.clone(),
        _ => return Ok(()),
    };
    if !elems.is_empty() && vm.is_readonly(id) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let mut new_elems: Vec<Value> = Vec::with_capacity(elems.len());
    for (idx, el) in elems.into_iter().enumerate() {
        if vm.is_readonly_array_elem(id, idx) {
            for nv in new_elems {
                if nv.is_heap() {
                    vm.heap.release(nv);
                }
            }
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        if let Some(eid) = el.as_heap() {
            if matches!(vm.heap.get(eid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. })) {
                chop_one_slot_cold(vm, el, last_ch, last_tainted)?;
                vm.heap.retain(el);
                new_elems.push(el);
                continue;
            }
        }
        let was_utf8 = crate::stdlib::is_utf8_flagged(vm, el);
        let (mut s, ov_tainted) = if !vm.overloads.is_empty() && vm.is_overloaded(el) {
            vm.overload_to_perl_string_tainted_cold(el)?
        } else {
            (el.to_perl_string(&vm.heap, &vm.interner).into_owned(), false)
        };
        let was_tainted = (vm.taint_mode != 0 && vm.is_value_tainted(el)) || ov_tainted;
        if let Some(c) = pop_perl_char_cold(&mut s) {
            *last_ch = c;
            *last_tainted |= was_tainted;
            let mut nv = if was_utf8 {
                let sid = vm.heap.alloc(HeapObj::Str(s));
                let v = Value::from_heap(sid);
                crate::stdlib::mark_utf8_str_val(vm, v);
                v
            } else {
                vm.heap.alloc_str(s)
            };
            if was_tainted {
                let tv = vm.taint_value(nv);
                vm.heap.release(nv);
                nv = tv;
            }
            new_elems.push(nv);
        } else {
            last_ch.clear();
            *last_tainted |= was_tainted;
            vm.heap.retain(el);
            new_elems.push(el);
        }
    }
    if let Some(HeapObj::Array(ref mut arr)) = vm.heap.get_mut(id) {
        let old = std::mem::replace(arr, new_elems);
        for ov in old {
            if ov.is_heap() {
                vm.heap.release(ov);
            }
        }
    } else {
        for nv in new_elems {
            if nv.is_heap() {
                vm.heap.release(nv);
            }
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn chop_hash_cold(vm: &mut Vm, id: GcId, last_ch: &mut String, last_tainted: &mut bool) -> VmResult<()> {
    if let Some(tie_obj) = vm.tied_hashes.get_live(id, &vm.heap) {
        let mut key = match call_tied_method_opt(vm, tie_obj, SymId::FIRSTKEY, &[], Context::Scalar) {
            Some(r) => r?,
            None => Value::UNDEF,
        };
        while key.is_defined(&vm.heap) {
            let ks = key.to_perl_string(&vm.heap, &vm.interner).into_owned();
            if let Err(e) = vm.check_hash_write_allowed(id, &ks) {
                vm.heap.release(key);
                return Err(e);
            }
            let val = call_tied_method_opt(vm, tie_obj, SymId::FETCH, &[key], Context::Scalar)
                .transpose()?
                .unwrap_or(Value::UNDEF);
            let was_utf8 = crate::stdlib::is_utf8_flagged(vm, val);
            let (mut s, ov_tainted) = if !vm.overloads.is_empty() && vm.is_overloaded(val) {
                vm.overload_to_perl_string_tainted_cold(val)?
            } else {
                (val.to_perl_string(&vm.heap, &vm.interner).into_owned(), false)
            };
            let was_tainted = (vm.taint_mode != 0 && vm.is_value_tainted(val)) || ov_tainted;
            vm.heap.release(val);
            if let Some(c) = pop_perl_char_cold(&mut s) {
                *last_ch = c;
            } else {
                last_ch.clear();
            }
            *last_tainted |= was_tainted;
            let mut nv = vm.heap.alloc_str(s);
            if was_utf8 {
                crate::stdlib::mark_utf8_str_val(vm, nv);
            }
            if was_tainted {
                let tv = vm.taint_value(nv);
                vm.heap.release(nv);
                nv = tv;
            }
            if let Some(res) = call_tied_method_opt(vm, tie_obj, SymId::STORE, &[key, nv], Context::Void) {
                let rv = res?;
                vm.heap.release(rv);
            }
            vm.heap.release(nv);
            let next = match call_tied_method_opt(vm, tie_obj, SymId::NEXTKEY, &[key], Context::Scalar) {
                Some(r) => r?,
                None => Value::UNDEF,
            };
            vm.heap.release(key);
            key = next;
        }
        return Ok(());
    }
    let pairs: Vec<(String, Value)> = match vm.heap.get(id) {
        Some(HeapObj::Hash(h)) => h.entries_vec(),
        _ => return Ok(()),
    };
    for (k, v) in pairs {
        if vm.is_readonly(id) || vm.is_readonly_hash_key(id, &k) {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        if let Some(vid) = v.as_heap() {
            if matches!(vm.heap.get(vid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. })) {
                chop_one_slot_cold(vm, v, last_ch, last_tainted)?;
                continue;
            }
        }
        let was_utf8 = crate::stdlib::is_utf8_flagged(vm, v);
        let (mut s, ov_tainted) = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
            vm.overload_to_perl_string_tainted_cold(v)?
        } else {
            (v.to_perl_string(&vm.heap, &vm.interner).into_owned(), false)
        };
        let was_tainted = (vm.taint_mode != 0 && vm.is_value_tainted(v)) || ov_tainted;
        if let Some(c) = pop_perl_char_cold(&mut s) {
            *last_ch = c;
            *last_tainted |= was_tainted;
            let mut nv = if was_utf8 {
                let sid = vm.heap.alloc(HeapObj::Str(s));
                let val = Value::from_heap(sid);
                crate::stdlib::mark_utf8_str_val(vm, val);
                val
            } else {
                vm.heap.alloc_str(s)
            };
            if was_tainted {
                let tv = vm.taint_value(nv);
                vm.heap.release(nv);
                nv = tv;
            }
            if let Some(HeapObj::Hash(ref mut hm)) = vm.heap.get_mut(id) {
                if let Some(old) = hm.insert(k, nv) {
                    if old.is_heap() {
                        vm.heap.release(old);
                    }
                }
            } else {
                vm.heap.release(nv);
            }
        } else {
            last_ch.clear();
            *last_tainted |= was_tainted;
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn builtin_chop_impl(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let mut last_ch = String::new();
    let mut last_tainted = false;
    if args.is_empty() {
        let us_cell = vm
            .stashes
            .get(&(SymId::MAIN, SymId::UNDERSCORE))
            .and_then(|&gid| match vm.heap.get(gid) {
                Some(HeapObj::Glob(g)) => g.scalar,
                _ => None,
            });
        if let Some(cid) = us_cell {
            chop_one_slot_cold(vm, Value::from_heap(cid), &mut last_ch, &mut last_tainted)?;
        } else {
            let u = vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
            let (mut s, ov_tainted) = if !vm.overloads.is_empty() && vm.is_overloaded(u) {
                vm.overload_to_perl_string_tainted_cold(u)?
            } else {
                (u.to_perl_string(&vm.heap, &vm.interner).into_owned(), false)
            };
            last_tainted = (vm.taint_mode != 0 && vm.is_value_tainted(u)) || ov_tainted;
            if let Some(c) = pop_perl_char_cold(&mut s) {
                last_ch = c;
                let mut nv = vm.heap.alloc_str(s);
                if last_tainted {
                    let tv = vm.taint_value(nv);
                    vm.heap.release(nv);
                    nv = tv;
                }
                vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, nv);
                vm.heap.release(nv);
            }
        }
    } else {
        for &a in args {
            if let Some(id) = a.as_heap() {
                match vm.heap.get(id) {
                    Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }) => {
                        chop_one_slot_cold(vm, a, &mut last_ch, &mut last_tainted)?;
                    }
                    Some(HeapObj::Array(_)) => {
                        chop_array_cold(vm, id, &mut last_ch, &mut last_tainted)?;
                    }
                    Some(HeapObj::Hash(_)) => {
                        chop_hash_cold(vm, id, &mut last_ch, &mut last_tainted)?;
                    }
                    Some(HeapObj::Ref(tid) | HeapObj::WeakRef(tid, _)) => {
                        let tid = *tid;
                        match vm.heap.get(tid) {
                            Some(HeapObj::Array(_)) => chop_array_cold(vm, tid, &mut last_ch, &mut last_tainted)?,
                            Some(HeapObj::Hash(_)) => chop_hash_cold(vm, tid, &mut last_ch, &mut last_tainted)?,
                            _ => {
                                let mut s = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
                                if let Some(c) = pop_perl_char_cold(&mut s) {
                                    last_ch = c;
                                } else {
                                    last_ch.clear();
                                }
                            }
                        }
                    }
                    Some(HeapObj::Str(_)) => {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    _ => {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                }
            } else {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
        }
    }
    let res = vm.heap.alloc_str(last_ch);
    if last_tainted {
        let tv = vm.taint_value(res);
        vm.heap.release(res);
        Ok(tv)
    } else {
        Ok(res)
    }
}

#[inline(never)]
fn is_ascii_locale_mode(vm: &Vm, v: Value, s: &str) -> bool {
    if vm.cur_use_locale() {
        !vm.is_posix_locale_utf8() && !s.chars().any(|c| (c as u32) > 0xFF)
    } else if !vm.cur_unicode_strings() {
        !crate::stdlib::is_utf8_flagged(vm, v) && !s.chars().any(|c| (c as u32) > 0xFF)
    } else {
        false
    }
}

#[inline(never)]
fn case_convert_builtin(vm: &mut Vm, orig_v: Value, op_name: &'static str, mode: u8) -> VmResult<Value> {
    let mut eff_v = orig_v;
    let mut eff_owned = false;
    if !vm.overloads.is_empty() && vm.is_overloaded(orig_v) {
        if let Some(res) = vm.call_unary_overload(orig_v, "\"\"") {
            eff_v = res?;
            eff_owned = true;
        } else {
            let (s, ov_t) = vm.overload_to_perl_string_tainted_cold(orig_v)?;
            let sv = vm.heap.alloc_str(s);
            eff_v = if vm.taint_mode != 0 && ov_t {
                let tv = vm.taint_value(sv);
                if sv.is_heap() { vm.heap.release(sv); }
                tv
            } else {
                sv
            };
            eff_owned = true;
        }
    }
    if !eff_v.is_defined(&vm.heap) {
        let warn_uninit = (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::UNINITIALIZED) != 0
            || vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap);
        if warn_uninit {
            let msg = vm.err_at(&format!("Use of uninitialized value in {}", op_name));
            let _ = vm.emit_runtime_warning(msg);
        }
        let tainted = vm.taint_mode != 0 && (vm.is_value_tainted(orig_v) || vm.is_value_tainted(eff_v));
        if eff_owned {
            vm.heap.release(eff_v);
        }
        let empty = vm.heap.alloc_str(String::new());
        if tainted {
            let tv = vm.taint_value(empty);
            vm.heap.release(empty);
            return Ok(tv);
        }
        return Ok(empty);
    }
    let in_utf8 = crate::stdlib::is_utf8_flagged(vm, eff_v);
    let tainted = vm.taint_mode != 0
        && (vm.cur_use_locale() || vm.is_value_tainted(orig_v) || vm.is_value_tainted(eff_v));
    let max_bytes = vm.effective_str_budget();
    let out_res: VmResult<String> = (|| {
        let raw = eff_v.to_perl_string(&vm.heap, &vm.interner);
        if raw.len() > max_bytes {
            return Err("Out of memory during string extend\n".to_owned());
        }
        if raw.is_ascii() {
            Ok(match mode {
                0 | 1 => raw.to_ascii_lowercase(),
                2 => raw.to_ascii_uppercase(),
                3 => {
                    let mut chars = raw.chars();
                    match chars.next() {
                        None => String::new(),
                        Some(c) => {
                            let mut s = String::new();
                            s.try_reserve(raw.len())
                                .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                            s.push(c.to_ascii_lowercase());
                            s.push_str(chars.as_str());
                            s
                        }
                    }
                }
                _ => {
                    let mut chars = raw.chars();
                    match chars.next() {
                        None => String::new(),
                        Some(c) => {
                            let mut s = String::new();
                            s.try_reserve(raw.len())
                                .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                            s.push(c.to_ascii_uppercase());
                            s.push_str(chars.as_str());
                            s
                        }
                    }
                }
            })
        } else if is_cur_bytes_mode(vm) {
            let bm = match mode {
                0 | 1 => 0,
                2 => 1,
                3 => 2,
                _ => 3,
            };
            let s = case_convert_bytes_mode(vm, eff_v, &raw, bm);
            if s.len() > max_bytes {
                return Err("Out of memory during string extend\n".to_owned());
            }
            Ok(s)
        } else if is_ascii_locale_mode(vm, eff_v, &raw) {
            Ok(match mode {
                0 | 1 => raw.to_ascii_lowercase(),
                2 => raw.to_ascii_uppercase(),
                3 => {
                    let mut chars = raw.chars();
                    match chars.next() {
                        None => String::new(),
                        Some(c) if !c.is_ascii() => raw.into_owned(),
                        Some(c) => {
                            let mut s = String::new();
                            s.try_reserve(raw.len())
                                .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                            s.push(c.to_ascii_lowercase());
                            s.push_str(chars.as_str());
                            s
                        }
                    }
                }
                _ => {
                    let mut chars = raw.chars();
                    match chars.next() {
                        None => String::new(),
                        Some(c) if !c.is_ascii() => raw.into_owned(),
                        Some(c) => {
                            let mut s = String::new();
                            s.try_reserve(raw.len())
                                .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                            s.push(c.to_ascii_uppercase());
                            s.push_str(chars.as_str());
                            s
                        }
                    }
                }
            })
        } else if vm.cur_use_locale() && !vm.is_posix_locale_utf8() {
            // Non-UTF-8 locale (e.g. C) with mixed <=0xFF and >0xFF chars:
            // characters <= 0xFF use ASCII-only rules, while > 0xFF use Unicode rules.
            let mut res = String::new();
            res.try_reserve(raw.len())
                .map_err(|_| "Out of memory during string extend\n".to_owned())?;
            match mode {
                0 => {
                    for c in raw.chars() {
                        if (c as u32) <= 0xFF {
                            let lc = c.to_ascii_lowercase();
                            if res.len().saturating_add(lc.len_utf8()) > max_bytes {
                                return Err("Out of memory during string extend\n".to_owned());
                            }
                            res.push(lc);
                        } else {
                            for lc in c.to_lowercase() {
                                if res.len().saturating_add(lc.len_utf8()) > max_bytes {
                                    return Err("Out of memory during string extend\n".to_owned());
                                }
                                res.push(lc);
                            }
                        }
                    }
                }
                1 => {
                    for c in raw.chars() {
                        if (c as u32) <= 0xFF {
                            let lc = c.to_ascii_lowercase();
                            if res.len().saturating_add(lc.len_utf8()) > max_bytes {
                                return Err("Out of memory during string extend\n".to_owned());
                            }
                            res.push(lc);
                        } else {
                            let mut buf = [0u8; 4];
                            let fc = crate::value::perl_fc(c.encode_utf8(&mut buf));
                            if res.len().saturating_add(fc.len()) > max_bytes {
                                return Err("Out of memory during string extend\n".to_owned());
                            }
                            res.push_str(&fc);
                        }
                    }
                }
                2 => {
                    for c in raw.chars() {
                        if (c as u32) <= 0xFF {
                            let uc = c.to_ascii_uppercase();
                            if res.len().saturating_add(uc.len_utf8()) > max_bytes {
                                return Err("Out of memory during string extend\n".to_owned());
                            }
                            res.push(uc);
                        } else {
                            for uc in c.to_uppercase() {
                                if res.len().saturating_add(uc.len_utf8()) > max_bytes {
                                    return Err("Out of memory during string extend\n".to_owned());
                                }
                                res.push(uc);
                            }
                        }
                    }
                }
                3 => {
                    let mut chars = raw.chars();
                    if let Some(c) = chars.next() {
                        if (c as u32) <= 0xFF {
                            res.push(c.to_ascii_lowercase());
                        } else {
                            for lc in c.to_lowercase() {
                                res.push(lc);
                            }
                        }
                        let rest = chars.as_str();
                        if res.len().saturating_add(rest.len()) > max_bytes {
                            return Err("Out of memory during string extend\n".to_owned());
                        }
                        res.push_str(rest);
                    }
                }
                _ => {
                    let mut chars = raw.chars();
                    if let Some(c) = chars.next() {
                        if (c as u32) <= 0xFF {
                            res.push(c.to_ascii_uppercase());
                        } else {
                            res.push_str(&crate::stdlib::titlecase_char_string(c));
                        }
                        let rest = chars.as_str();
                        if res.len().saturating_add(rest.len()) > max_bytes {
                            return Err("Out of memory during string extend\n".to_owned());
                        }
                        res.push_str(rest);
                    }
                }
            }
            Ok(res)
        } else {
            match mode {
                0 => {
                    let mut res = String::new();
                    res.try_reserve(raw.len())
                        .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                    for c in raw.chars() {
                        for lc in c.to_lowercase() {
                            if res.len().saturating_add(lc.len_utf8()) > max_bytes {
                                return Err("Out of memory during string extend\n".to_owned());
                            }
                            res.push(lc);
                        }
                    }
                    Ok(res)
                }
                1 => {
                    let mut res = String::new();
                    res.try_reserve(raw.len())
                        .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                    for c in raw.chars() {
                        let mut buf = [0u8; 4];
                        let fc = crate::value::perl_fc(c.encode_utf8(&mut buf));
                        if res.len().saturating_add(fc.len()) > max_bytes {
                            return Err("Out of memory during string extend\n".to_owned());
                        }
                        res.push_str(&fc);
                    }
                    Ok(res)
                }
                2 => {
                    if raw.contains('\u{0345}') {
                        let chars: Vec<char> = raw.chars().collect();
                        let mut res = String::new();
                        res.try_reserve(raw.len())
                            .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                        let mut i = 0;
                        while i < chars.len() {
                            if chars[i] == '\u{0345}' {
                                let mut j = i + 1;
                                while j < chars.len() && is_combining_mark(chars[j]) {
                                    if res.len().saturating_add(chars[j].len_utf8()) > max_bytes {
                                        return Err("Out of memory during string extend\n".to_owned());
                                    }
                                    res.push(chars[j]);
                                    j += 1;
                                }
                                if res.len().saturating_add('\u{0399}'.len_utf8()) > max_bytes {
                                    return Err("Out of memory during string extend\n".to_owned());
                                }
                                res.push('\u{0399}');
                                i = j;
                            } else {
                                for uc in chars[i].to_uppercase() {
                                    if res.len().saturating_add(uc.len_utf8()) > max_bytes {
                                        return Err("Out of memory during string extend\n".to_owned());
                                    }
                                    res.push(uc);
                                }
                                i += 1;
                            }
                        }
                        Ok(res)
                    } else {
                        let mut res = String::new();
                        res.try_reserve(raw.len())
                            .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                        for c in raw.chars() {
                            for uc in c.to_uppercase() {
                                if res.len().saturating_add(uc.len_utf8()) > max_bytes {
                                    return Err("Out of memory during string extend\n".to_owned());
                                }
                                res.push(uc);
                            }
                        }
                        Ok(res)
                    }
                }
                3 => {
                    let mut chars = raw.chars();
                    match chars.next() {
                        None => Ok(String::new()),
                        Some(c) => {
                            let head = c.to_lowercase().to_string();
                            let rest = chars.as_str();
                            let total = head.len().saturating_add(rest.len());
                            if total > max_bytes {
                                return Err("Out of memory during string extend\n".to_owned());
                            }
                            let mut s = String::new();
                            s.try_reserve(total)
                                .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                            s.push_str(&head);
                            s.push_str(rest);
                            Ok(s)
                        }
                    }
                }
                _ => {
                    let mut chars = raw.chars();
                    match chars.next() {
                        None => Ok(String::new()),
                        Some(c) => {
                            let head = crate::stdlib::titlecase_char_string(c);
                            let rest = chars.as_str();
                            let total = head.len().saturating_add(rest.len());
                            if total > max_bytes {
                                return Err("Out of memory during string extend\n".to_owned());
                            }
                            let mut s = String::new();
                            s.try_reserve(total)
                                .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                            s.push_str(&head);
                            s.push_str(rest);
                            Ok(s)
                        }
                    }
                }
            }
        }
    })();
    if eff_owned {
        vm.heap.release(eff_v);
    }
    let out = out_res?;
    let out_utf8 = in_utf8 || out.chars().any(|c| (c as u32) > 0xFF);
    let mut res = if out_utf8 {
        let sid = vm.heap.alloc(HeapObj::Str(out));
        let v = Value::from_heap(sid);
        crate::stdlib::mark_utf8_str_val(vm, v);
        v
    } else {
        vm.heap.alloc_str(out)
    };
    if tainted {
        let tv = vm.taint_value(res);
        vm.heap.release(res);
        res = tv;
    }
    Ok(res)
}

#[cold]
#[inline(never)]
fn case_convert_bytes_mode(vm: &Vm, v: Value, s: &str, mode: u8) -> String {
    let is_utf8 = crate::stdlib::is_utf8_flagged(vm, v) || s.chars().any(|c| (c as u32) > 0xFF);
    let mut raw = perl_str_to_raw_bytes(s, is_utf8);
    match mode {
        0 => raw.make_ascii_lowercase(),
        1 => raw.make_ascii_uppercase(),
        2 => {
            if let Some(b) = raw.first_mut() {
                b.make_ascii_lowercase();
            }
        }
        3 => {
            if let Some(b) = raw.first_mut() {
                b.make_ascii_uppercase();
            }
        }
        _ => {}
    }
    raw_bytes_to_perl_str(&raw)
}

#[inline(never)]
fn do_stat_resolve(
    vm: &mut Vm,
    operand: Value,
    is_lstat: bool,
    is_tb: bool,
    is_filetest: bool,
) -> StatOutcome {
    ensure_basetime_init(vm);
    if is_underscore_handle(vm, operand) {
        let cached = vm
            .ext_state::<LastStatCache>(EXT_LAST_STAT)
            .cloned()
            .unwrap_or_default();
        if is_lstat && cached.has_stat_type && !cached.was_lstat {
            let msg = if is_filetest {
                "The stat preceding -l _ wasn't an lstat"
            } else {
                "The stat preceding lstat() wasn't an lstat"
            };
            return StatOutcome::Croak(vm.err_at(msg));
        }
        if !cached.valid {
            let eno = if is_tb && cached.errno != 0 {
                cached.errno
            } else {
                9
            };
            return StatOutcome::Err(eno);
        }
        return StatOutcome::Ok {
            fields: cached.fields,
            path: cached.last_path,
            io_id: cached.last_io_id,
        };
    }

    let explicit_fh = is_explicit_fh_arg(vm, operand);
    if let Some(io_id) = resolve_io_id_ext(vm, operand) {
        let meta_res: Result<fs::Metadata, i32> = match vm.heap.get(io_id) {
            Some(HeapObj::Io(io)) => match &io.inner {
                IoInner::Closed => Err(9),
                IoInner::DirRead(_, _) => {
                    let dir_path = vm.dir_paths.get(&io_id.0).cloned();
                    match dir_path {
                        Some(p) => vm
                            .sysops
                            .metadata(Path::new(&p))
                            .map_err(|e| e.errno()),
                        None => Err(9),
                    }
                }
                IoInner::File(f) => f.metadata().map_err(|e| e.raw_os_error().unwrap_or(9)),
                IoInner::ReadBuf(r) => r.get_ref().metadata().map_err(|e| e.raw_os_error().unwrap_or(9)),
                _ => {
                    if !io.name.is_empty()
                        && !io.name.starts_with('<')
                        && !io.name.starts_with("fd(")
                    {
                        vm.sysops
                            .metadata(Path::new(&io.name))
                            .map_err(|e| e.errno())
                    } else {
                        Err(9)
                    }
                }
            },
            _ => Err(9),
        };
        return match meta_res {
            Ok(m) => {
                let fields = stat_metadata_to_fields(&m);
                *vm.ext_state_mut::<LastStatCache>(EXT_LAST_STAT) = LastStatCache {
                    valid: true,
                    has_stat_type: true,
                    was_lstat: false,
                    errno: 0,
                    fields,
                    last_path: None,
                    last_io_id: Some(io_id),
                    last_overloaded_obj: None,
                };
                StatOutcome::Ok {
                    fields,
                    path: None,
                    io_id: Some(io_id),
                }
            }
            Err(eno) => {
                *vm.ext_state_mut::<LastStatCache>(EXT_LAST_STAT) = LastStatCache {
                    valid: false,
                    has_stat_type: true,
                    was_lstat: false,
                    errno: eno,
                    fields: [0; 13],
                    last_path: None,
                    last_io_id: None,
                    last_overloaded_obj: None,
                };
                StatOutcome::Err(eno)
            }
        };
    }

    if explicit_fh {
        *vm.ext_state_mut::<LastStatCache>(EXT_LAST_STAT) = LastStatCache {
            valid: false,
            has_stat_type: true,
            was_lstat: false,
            errno: 9,
            fields: [0; 13],
            last_path: None,
            last_io_id: None,
            last_overloaded_obj: None,
        };
        return StatOutcome::Err(9);
    }

    let path = if !vm.overloads.is_empty() && vm.is_overloaded(operand) {
        match vm.overload_to_perl_string(operand) {
            Ok(s) => s,
            Err(e) => return StatOutcome::Croak(e),
        }
    } else {
        operand.to_perl_string(&vm.heap, &vm.interner).into_owned()
    };
    if path.contains('\0') {
        *vm.ext_state_mut::<LastStatCache>(EXT_LAST_STAT) = LastStatCache {
            valid: false,
            has_stat_type: true,
            was_lstat: is_lstat,
            errno: 2,
            fields: [0; 13],
            last_path: Some(path),
            last_io_id: None,
            last_overloaded_obj: None,
        };
        return StatOutcome::Err(2);
    }

    let meta = if is_lstat {
        vm.sysops.symlink_metadata(Path::new(&path))
    } else {
        vm.sysops.metadata(Path::new(&path))
    };
    match meta {
        Ok(m) => {
            let fields = stat_metadata_to_fields(&m);
            *vm.ext_state_mut::<LastStatCache>(EXT_LAST_STAT) = LastStatCache {
                valid: true,
                has_stat_type: true,
                was_lstat: is_lstat,
                errno: 0,
                fields,
                last_path: Some(path.clone()),
                last_io_id: None,
                last_overloaded_obj: None,
            };
            StatOutcome::Ok {
                fields,
                path: Some(path),
                io_id: None,
            }
        }
        Err(e) => {
            let eno = if is_unopened_bareword_fh(&path) {
                9
            } else {
                e.errno()
            };
            *vm.ext_state_mut::<LastStatCache>(EXT_LAST_STAT) = LastStatCache {
                valid: false,
                has_stat_type: true,
                was_lstat: is_lstat,
                errno: eno,
                fields: [0; 13],
                last_path: Some(path),
                last_io_id: None,
                last_overloaded_obj: None,
            };
            StatOutcome::Err(eno)
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_stat_or_lstat(
    vm: &mut Vm,
    is_lstat: bool,
    arg_opt: Option<Value>,
    ctx: Context,
) -> VmResult<Value> {
    let (operand, op_owned) = if let Some(v) = arg_opt {
        (v, false)
    } else {
        read_underscore_maybe_tied(vm)?
    };
    let outcome = do_stat_resolve(vm, operand, is_lstat, false, false);
    if op_owned {
        vm.heap.release(operand);
    }
    match outcome {
        StatOutcome::Ok { fields, .. } => {
            vm.list_buf.clear();
            for f in fields {
                vm.list_buf.push(Value::from_i64(f, &mut vm.heap));
            }
            if ctx == Context::List {
                vm.list_written = true;
                Ok(Value::from_i48_unchecked(13))
            } else {
                Ok(Value::ONE)
            }
        }
        StatOutcome::Croak(msg) => Err(msg),
        StatOutcome::Err(eno) => {
            set_os_errno(vm, eno);
            vm.list_buf.clear();
            if ctx == Context::List {
                vm.list_written = true;
                Ok(Value::ZERO)
            } else {
                Ok(Value::FALSE)
            }
        }
    }
}

#[cold]
#[inline(never)]
fn chdir_env_home_or_logdir(vm: &mut Vm) -> VmResult<Option<String>> {
    if vm.taint_mode != 0 {
        vm.seed_taint_env_if_needed();
    }
    let env_id = vm.get_global_hash(SymId::MAIN, SymId::ENV);
    let mut found: Option<Value> = None;
    if let Some(HeapObj::Hash(m)) = vm.heap.get(env_id) {
        for key in ["HOME", "LOGDIR"] {
            if let Some(v) = m.get_str(key) {
                if v.is_defined(&vm.heap) {
                    found = Some(v);
                    break;
                }
            }
        }
    }
    let Some(raw) = found else {
        return Ok(None);
    };
    let v = vm.deref_lvalue_owned(raw)?;
    if vm.taint_mode != 0 {
        if let Err(e) = vm.require_untainted(v, "dependency in chdir") {
            vm.heap.release(v);
            return Err(e);
        }
    }
    let path = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
    vm.heap.release(v);
    Ok(Some(path))
}

#[cold]
#[inline(never)]
fn builtin_chdir(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if vm.taint_mode != 0 {
        check_taint_args(vm, args, "dependency in chdir")?;
    }
    let Some(&arg) = args.first().filter(|v| v.is_defined(&vm.heap)) else {
        let Some(path) = chdir_env_home_or_logdir(vm)? else {
            set_os_errno(vm, 22);
            return Ok(Value::FALSE);
        };
        return match vm.sysops.set_current_dir(Path::new(&path)) {
            Ok(()) => Ok(Value::ONE),
            Err(e) => {
                set_os_errno(vm, e.errno());
                Ok(Value::FALSE)
            }
        };
    };
    let explicit_fh = is_explicit_fh_arg(vm, arg);
    if let Some(io_id) = resolve_io_id_ext(vm, arg) {
        let (is_closed, is_dir, fh_path) = match vm.heap.get(io_id) {
            Some(HeapObj::Io(io)) => (
                matches!(io.inner, IoInner::Closed),
                matches!(io.inner, IoInner::DirRead(_, _)),
                io.name.clone(),
            ),
            _ => (true, false, String::new()),
        };
        if is_closed {
            set_os_errno(vm, 9);
            let name = arg.to_perl_string(&vm.heap, &vm.interner);
            let w = vm.err_at_cur_parts("chdir() on closed filehandle ", &name, "");
            let _ = vm.emit_runtime_warning(w);
            return Ok(Value::FALSE);
        }
        if is_dir {
            return Err(vm.err_at("The dirfd function is unimplemented"));
        }
        if !fh_path.is_empty() && !fh_path.starts_with('<') && !fh_path.starts_with("fd(") {
            return match vm.sysops.set_current_dir(Path::new(&fh_path)) {
                Ok(()) => Ok(Value::ONE),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::FALSE)
                }
            };
        }
        set_os_errno(vm, 9);
        return Ok(Value::FALSE);
    }
    if explicit_fh {
        set_os_errno(vm, 9);
        let name = arg.to_perl_string(&vm.heap, &vm.interner);
        let w = vm.err_at_cur_parts("chdir() on unopened filehandle ", &name, "");
        let _ = vm.emit_runtime_warning(w);
        return Ok(Value::FALSE);
    }
    let (path, pt) = arg_to_pathname_tainted(vm, arg)?;
    if vm.taint_mode != 0 && pt {
        vm.check_taint_op("dependency in chdir")?;
    }
    if is_unopened_bareword_fh(&path) && !vm.sysops.exists(Path::new(&path)) {
        set_os_errno(vm, 9);
        let w = vm.err_at_cur_parts("chdir() on unopened filehandle ", &path, "");
        let _ = vm.emit_runtime_warning(w);
        return Ok(Value::FALSE);
    }
    match vm.sysops.set_current_dir(Path::new(&path)) {
        Ok(()) => Ok(Value::ONE),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::FALSE)
        }
    }
}

#[inline(never)]
fn builtin_vec(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 3 {
        return Ok(Value::ZERO);
    }
    let bits_i = if !vm.overloads.is_empty() && vm.is_overloaded(args[2]) {
        let f = vm.overload_to_f64(args[2])?;
        if f.is_finite() { f.trunc() as i64 } else { 0 }
    } else {
        args[2].to_i64(&vm.heap)
    };
    let bits = match bits_i {
        1 | 2 | 4 | 8 | 16 | 32 | 64 => bits_i as usize,
        _ => {
            return Err(format!(
                "Illegal number of bits in vec: {} at {} line {}.\n",
                bits_i,
                vm.current_file(),
                vm.current_line()
            ))
        }
    };
    let is_lval = args.len() >= 4;
    let off_ov_f = if !vm.overloads.is_empty() && vm.is_overloaded(args[1]) {
        Some(vm.overload_to_f64(args[1])?)
    } else {
        None
    };
    // Parse offset accurately preserving unsigned UV / huge float values (RT #130915)
    let off_opt: Result<Option<usize>, String> = if off_ov_f.is_none() {
        if let Some(iv) = args[1].as_exact_i128(&vm.heap) {
            if iv < 0 {
                if is_lval {
                    Err(vm.err_at("Negative offset to vec in lvalue context"))
                } else {
                    Ok(None)
                }
            } else {
                let u = iv as u128;
                let bytes_needed = if bits < 8 {
                    u.checked_mul(bits as u128).map(|b| b / 8 + 1)
                } else {
                    let nb = (bits / 8) as u128;
                    u.checked_mul(nb).and_then(|b| b.checked_add(nb))
                };
                let max_alloc: u128 = vm.budget.max_str_bytes as u128;
                match bytes_needed {
                    Some(bn) if bn <= max_alloc && u <= (usize::MAX as u128) => Ok(Some(u as usize)),
                    _ => {
                        if is_lval {
                            Err("Out of memory!\n".to_owned())
                        } else {
                            Ok(None)
                        }
                    }
                }
            }
        } else {
            let fv = args[1].to_f64(&vm.heap);
            if fv < 0.0 {
                if is_lval {
                    Err(vm.err_at("Negative offset to vec in lvalue context"))
                } else {
                    Ok(None)
                }
            } else if !fv.is_finite() || fv >= (vm.budget.max_str_bytes as f64) * 8.0 {
                if is_lval {
                    Err("Out of memory!\n".to_owned())
                } else {
                    Ok(None)
                }
            } else {
                let u = fv as u128;
                let bytes_needed = if bits < 8 {
                    u.checked_mul(bits as u128).map(|b| b / 8 + 1)
                } else {
                    let nb = (bits / 8) as u128;
                    u.checked_mul(nb).and_then(|b| b.checked_add(nb))
                };
                let max_alloc: u128 = vm.budget.max_str_bytes as u128;
                match bytes_needed {
                    Some(bn) if bn <= max_alloc => Ok(Some(u as usize)),
                    _ => {
                        if is_lval {
                            Err("Out of memory!\n".to_owned())
                        } else {
                            Ok(None)
                        }
                    }
                }
            }
        }
    } else {
        let fv = off_ov_f.unwrap_or(0.0);
        if fv < 0.0 {
            if is_lval {
                Err(vm.err_at("Negative offset to vec in lvalue context"))
            } else {
                Ok(None)
            }
        } else if !fv.is_finite() || fv >= (vm.budget.max_str_bytes as f64) * 8.0 {
            if is_lval {
                Err("Out of memory!\n".to_owned())
            } else {
                Ok(None)
            }
        } else {
            let u = fv as u128;
            let bytes_needed = if bits < 8 {
                u.checked_mul(bits as u128).map(|b| b / 8 + 1)
            } else {
                let nb = (bits / 8) as u128;
                u.checked_mul(nb).and_then(|b| b.checked_add(nb))
            };
            let max_alloc: u128 = vm.budget.max_str_bytes as u128;
            match bytes_needed {
                Some(bn) if bn <= max_alloc => Ok(Some(u as usize)),
                _ => {
                    if is_lval {
                        Err("Out of memory!\n".to_owned())
                    } else {
                        Ok(None)
                    }
                }
            }
        }
    };
    let off = match off_opt? {
        Some(o) => o,
        None => return Ok(Value::ZERO),
    };
    let tied_cid = if !vm.tied_scalars.is_empty() {
        args[0]
            .as_ref_target(&vm.heap)
            .or_else(|| args[0].as_heap())
            .filter(|&cid| vm.tied_scalars.contains_live(cid, &vm.heap))
    } else {
        None
    };
    if !is_lval {
        let (s, release_val) = if let Some(cid) = tied_cid {
            let fv = vm.read_cell_maybe_tied(cid)?;
            let st = if !vm.overloads.is_empty() && vm.is_overloaded(fv) {
                vm.overload_to_perl_string(fv)?
            } else {
                fv.to_perl_string(&vm.heap, &vm.interner).into_owned()
            };
            (st, Some(fv))
        } else {
            let sv = read_scalar_arg(vm, args[0]);
            let st = if !vm.overloads.is_empty() && vm.is_overloaded(sv) {
                vm.overload_to_perl_string(sv)?
            } else {
                sv.to_perl_string(&vm.heap, &vm.interner).into_owned()
            };
            (st, None)
        };
        if let Some(fv) = release_val {
            vm.heap.release(fv);
        }
        if !s.is_ascii() && s.chars().any(|c| (c as u32) > 0xFF) {
            return Err(vm.err_at("Use of strings with code points over 0xFF as arguments to vec is forbidden"));
        }
        let res = perl_vec_get(&s, off, bits);
        return Ok(Value::from_i128(res as i128, &mut vm.heap));
    }
    let readonly = if let Some(target) = args[0].as_ref_target(&vm.heap) {
        if matches!(vm.heap.get(target), Some(HeapObj::ScalarCell(_))) {
            vm.is_readonly(target)
        } else {
            true
        }
    } else if let Some(id) = args[0].as_heap() {
        if matches!(vm.heap.get(id), Some(HeapObj::ScalarCell(_))) {
            vm.is_readonly(id)
        } else {
            true
        }
    } else {
        true
    };
    if readonly {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let (mut s, mut vec_tainted) = if let Some(cid) = tied_cid {
        let fv = vm.read_cell_maybe_tied(cid)?;
        let (st, st_t) = arg_to_pathname_tainted(vm, fv)?;
        vm.heap.release(fv);
        (st, st_t)
    } else {
        let raw0 = read_scalar_arg(vm, args[0]);
        arg_to_pathname_tainted(vm, raw0)?
    };
    if vm.taint_mode != 0 && (vm.is_value_tainted(args[1]) || vm.is_value_tainted(args[2])) {
        vec_tainted = true;
    }
    if !s.is_ascii() && s.chars().any(|c| (c as u32) > 0xFF) {
        return Err(vm.err_at("Use of strings with code points over 0xFF as arguments to vec is forbidden"));
    }
    let (val, val_t) = if !vm.overloads.is_empty() && vm.is_overloaded(args[3]) {
        let (f, t) = arg_to_f64_tainted(vm, args[3])?;
        (f as i64 as u64, t)
    } else {
        let v = args[3]
            .as_exact_i128(&vm.heap)
            .map(|v| v as u64)
            .unwrap_or_else(|| args[3].to_i64(&vm.heap) as u64);
        (v, vm.taint_mode != 0 && vm.is_value_tainted(args[3]))
    };
    vec_tainted |= val_t;
    perl_vec_set(&mut s, off, bits, val);
    let nv_raw = vm.heap.alloc_str(s);
    let nv = if vm.taint_mode != 0 && vec_tainted {
        let tv = vm.taint_value(nv_raw);
        if nv_raw.is_heap() {
            vm.heap.release(nv_raw);
        }
        tv
    } else {
        nv_raw
    };
    let wres = if let Some(cid) = tied_cid {
        vm.write_cell_maybe_tied(cid, nv)
    } else {
        store_scalar_arg(vm, args[0], nv)
    };
    vm.heap.release(nv);
    wres?;
    let masked = if bits == 64 {
        val
    } else {
        val & ((1u64 << bits) - 1)
    };
    let out = Value::from_i128(masked as i128, &mut vm.heap);
    if vm.taint_mode != 0 && vec_tainted {
        let tv = vm.taint_value(out);
        if out.is_heap() {
            vm.heap.release(out);
        }
        Ok(tv)
    } else {
        Ok(out)
    }
}

#[inline]
fn read_underscore_maybe_tied(vm: &mut Vm) -> VmResult<(Value, bool)> {
    vm.get_underscore_maybe_tied()
}

#[inline(never)]
fn read_arg0_or_underscore(vm: &mut Vm, args: &[Value]) -> VmResult<(Value, bool)> {
    if let Some(&v) = args.first() {
        Ok((v, false))
    } else {
        read_underscore_maybe_tied(vm)
    }
}

#[inline(never)]
fn trunc_f64_to_int_val(vm: &mut Vm, n: f64) -> Value {
    let n = n.trunc();
    if !n.is_finite() {
        Value::from_f64(n)
    } else if n >= (i64::MIN as f64) && n < (i64::MAX as f64) {
        Value::from_i64(n as i64, &mut vm.heap)
    } else if n >= 0.0 && n < (u64::MAX as f64) {
        Value::from_i128((n as u64) as i128, &mut vm.heap)
    } else {
        Value::from_f64(n)
    }
}

#[inline(never)]
fn eval_unary_math_builtin<F>(vm: &mut Vm, v: Value, op: &str, compute: F) -> VmResult<Value>
where
    F: FnOnce(&mut Vm, f64) -> VmResult<Value>,
{
    if !vm.overloads.is_empty() && vm.is_overloaded(v) {
        if let Some(res) = call_unary_math_overload(vm, v, op) {
            return res;
        }
        let n = vm.overload_to_f64(v)?;
        return compute(vm, n);
    }
    if !v.is_defined(&vm.heap) {
        let wmask = vm.caller_warnings_mask(0);
        if (wmask & crate::bytecode::warn_flags::UNINITIALIZED) != 0 {
            let msg = format!(
                "Use of uninitialized value in {} at {} line {}.\n",
                op,
                vm.current_file(),
                vm.current_line()
            );
            vm.emit_runtime_warning(msg)?;
        }
    }
    let n = v.to_f64(&vm.heap);
    compute(vm, n)
}

#[cold]
#[inline(never)]
fn overload_fallback_is_false(vm: &mut Vm, v: Value) -> bool {
    if let Some(fb) = find_filetest_overload(vm, v, "fallback") {
        fb.is_defined(&vm.heap) && !fb.is_truthy(&vm.heap)
    } else {
        false
    }
}

#[cold]
#[inline(never)]
fn invoke_overload_handler_ctx(
    vm: &mut Vm,
    obj: Value,
    handler: Value,
    call_args: Vec<Value>,
    ctx: Context,
) -> VmResult<Value> {
    let is_clos = handler
        .as_heap()
        .and_then(|id| vm.heap.get(id))
        .is_some_and(|o| matches!(o, HeapObj::Closure { .. }));
    let saved_list = if ctx != Context::List {
        Some((std::mem::take(&mut vm.list_buf), vm.list_written))
    } else {
        None
    };
    if ctx != Context::List {
        vm.list_written = false;
    }
    let res = if is_clos {
        vm.heap.retain(handler);
        let r = vm.call_value(handler, call_args, ctx);
        vm.heap.release(handler);
        r
    } else {
        let mname = handler.to_perl_string(&vm.heap, &vm.interner).into_owned();
        let msym = vm.interner.intern(&mname);
        if let Some(mval) = find_method_on_obj(vm, obj, msym) {
            vm.heap.retain(mval);
            let r = vm.call_value(mval, call_args, ctx);
            vm.heap.release(mval);
            r
        } else {
            for a in call_args {
                vm.heap.release(a);
            }
            Err(vm.err_at(&format!("Can't locate overload method \"{}\"", mname)))
        }
    };
    if let Some((prev_buf, prev_lw)) = saved_list {
        for v in vm.list_buf.drain(..) {
            vm.heap.release(v);
        }
        vm.list_buf = prev_buf;
        vm.list_written = prev_lw;
    }
    res
}

#[cold]
#[inline(never)]
fn call_unary_math_overload(vm: &mut Vm, v: Value, op: &str) -> Option<VmResult<Value>> {
    if let Some(res) = vm.call_unary_overload(v, op) {
        return Some(res);
    }
    let fb_false = overload_fallback_is_false(vm, v);
    let has_num_conv = find_filetest_overload(vm, v, "0+").is_some()
        || find_filetest_overload(vm, v, "\"\"").is_some()
        || find_filetest_overload(vm, v, "bool").is_some();
    let fb_true = find_filetest_overload(vm, v, "fallback")
        .is_some_and(|fb| fb.is_defined(&vm.heap) && fb.is_truthy(&vm.heap));
    if fb_false || (!has_num_conv && !fb_true) {
        if let Some(nm) = find_filetest_overload(vm, v, "nomethod") {
            let op_v = vm.heap.alloc_str(op.to_owned());
            vm.heap.retain(v);
            return Some(invoke_overload_handler_ctx(
                vm,
                v,
                nm,
                vec![v, Value::UNDEF, Value::UNDEF, op_v],
                Context::Scalar,
            ));
        }
    }
    if fb_false {
        let pkg_name = v
            .as_blessable_or_target(&vm.heap)
            .and_then(|tid| vm.heap.blessed(tid))
            .map(|p| vm.interner.resolve(p).to_owned())
            .unwrap_or_else(|| "main".to_owned());
        return Some(Err(vm.err_at(&format!(
            "Operation \"{}\": no method found, argument in overloaded package {}",
            op, pkg_name
        ))));
    }
    None
}

#[cold]
#[inline(never)]
fn call_atan2_overload(vm: &mut Vm, y: Value, x: Value) -> Option<VmResult<Value>> {
    let oy = vm.is_overloaded(y);
    let ox = vm.is_overloaded(x);
    if oy {
        if let Some(h) = find_filetest_overload(vm, y, "atan2") {
            vm.heap.retain(y);
            vm.heap.retain(x);
            return Some(invoke_overload_handler_ctx(
                vm,
                y,
                h,
                vec![y, x, Value::FALSE],
                Context::Scalar,
            ));
        }
    }
    if ox {
        if let Some(h) = find_filetest_overload(vm, x, "atan2") {
            vm.heap.retain(x);
            vm.heap.retain(y);
            return Some(invoke_overload_handler_ctx(
                vm,
                x,
                h,
                vec![x, y, Value::ONE],
                Context::Scalar,
            ));
        }
    }
    let fb_false = (oy && overload_fallback_is_false(vm, y))
        || (ox && overload_fallback_is_false(vm, x));
    let has_num_conv = (!oy
        || find_filetest_overload(vm, y, "0+").is_some()
        || find_filetest_overload(vm, y, "\"\"").is_some()
        || find_filetest_overload(vm, y, "bool").is_some())
        && (!ox
            || find_filetest_overload(vm, x, "0+").is_some()
            || find_filetest_overload(vm, x, "\"\"").is_some()
            || find_filetest_overload(vm, x, "bool").is_some());
    let fb_true = if oy {
        find_filetest_overload(vm, y, "fallback")
            .is_some_and(|fb| fb.is_defined(&vm.heap) && fb.is_truthy(&vm.heap))
    } else {
        find_filetest_overload(vm, x, "fallback")
            .is_some_and(|fb| fb.is_defined(&vm.heap) && fb.is_truthy(&vm.heap))
    };
    if fb_false || (!has_num_conv && !fb_true) {
        if oy {
            if let Some(nm) = find_filetest_overload(vm, y, "nomethod") {
                let op_v = vm.heap.alloc_str("atan2".to_owned());
                vm.heap.retain(y);
                vm.heap.retain(x);
                return Some(invoke_overload_handler_ctx(
                    vm,
                    y,
                    nm,
                    vec![y, x, Value::FALSE, op_v],
                    Context::Scalar,
                ));
            }
        }
        if ox {
            if let Some(nm) = find_filetest_overload(vm, x, "nomethod") {
                let op_v = vm.heap.alloc_str("atan2".to_owned());
                vm.heap.retain(x);
                vm.heap.retain(y);
                return Some(invoke_overload_handler_ctx(
                    vm,
                    x,
                    nm,
                    vec![x, y, Value::ONE, op_v],
                    Context::Scalar,
                ));
            }
        }
    }
    if fb_false {
        let obj = if oy && overload_fallback_is_false(vm, y) { y } else { x };
        let pkg_name = obj
            .as_blessable_or_target(&vm.heap)
            .and_then(|tid| vm.heap.blessed(tid))
            .map(|p| vm.interner.resolve(p).to_owned())
            .unwrap_or_else(|| "main".to_owned());
        return Some(Err(vm.err_at(&format!(
            "Operation \"atan2\": no method found, argument in overloaded package {}",
            pkg_name
        ))));
    }
    None
}

#[cold]
#[inline(never)]
fn find_filetest_overload(vm: &mut Vm, v: Value, op: &str) -> Option<Value> {
    if vm.overloads.is_empty() {
        return None;
    }
    let tid = v.as_blessable_or_target(&vm.heap)?;
    let pkg = vm.heap.blessed(tid)?;
    let mro = vm.linear_isa(pkg);
    for cls in mro {
        if let Some(&h) = vm.overloads.get(&(cls, op.to_owned())) {
            return Some(h);
        }
    }
    None
}

#[cold]
#[inline(never)]
fn invoke_filetest_x_overload(vm: &mut Vm, obj: Value, handler: Value, flag: char) -> Value {
    let saved_list = std::mem::take(&mut vm.list_buf);
    let saved_lw = vm.list_written;
    vm.list_written = false;
    let mut fbuf = [0u8; 4];
    let fstr = flag.encode_utf8(&mut fbuf);
    let flag_val = vm.heap.alloc_str(fstr.to_owned());
    let is_clos = handler
        .as_heap()
        .and_then(|id| vm.heap.get(id))
        .is_some_and(|o| matches!(o, HeapObj::Closure { .. }));
    let res = if is_clos {
        vm.heap.retain(obj);
        vm.heap.retain(handler);
        let r = vm.call_value(handler, vec![obj, flag_val, Value::UNDEF], Context::Scalar);
        vm.heap.release(handler);
        r
    } else {
        let mname = handler.to_perl_string(&vm.heap, &vm.interner).into_owned();
        let msym = vm.interner.intern(&mname);
        let r = call_tied_method_opt(vm, obj, msym, &[flag_val, Value::UNDEF], Context::Scalar)
            .unwrap_or(Ok(Value::UNDEF));
        vm.heap.release(flag_val);
        r
    };
    for v in vm.list_buf.drain(..) {
        vm.heap.release(v);
    }
    vm.list_buf = saved_list;
    vm.list_written = saved_lw;
    res.unwrap_or(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn classify_filetest_fh(vm: &Vm, v: Value) -> Option<(bool, Option<String>)> {
    let id = v.as_heap()?;
    match vm.heap.get(id) {
        Some(HeapObj::Glob(g)) => Some((
            true,
            if g.name == SymId::EMPTY {
                None
            } else {
                Some(vm.interner.resolve(g.name).to_owned())
            },
        )),
        // Lexical fh (`open my $gv`) stores `HeapObj::Io` directly (`ref($gv) eq 'GLOB'`),
        // whereas `*FH{IO}` stores `HeapObj::Ref(Io)` (`ref($io) eq 'IO'`).
        Some(HeapObj::Io(_)) => Some((true, None)),
        Some(HeapObj::Ref(tid) | HeapObj::WeakRef(tid, _)) => match vm.heap.get(*tid) {
            Some(HeapObj::Glob(g)) => Some((
                true,
                if g.name == SymId::EMPTY {
                    None
                } else {
                    Some(vm.interner.resolve(g.name).to_owned())
                },
            )),
            Some(HeapObj::Io(_)) => Some((false, None)),
            Some(HeapObj::ScalarCell(inner)) => match inner.as_heap().and_then(|iid| vm.heap.get(iid)) {
                Some(HeapObj::Glob(g)) => Some((
                    true,
                    if g.name == SymId::EMPTY {
                        None
                    } else {
                        Some(vm.interner.resolve(g.name).to_owned())
                    },
                )),
                Some(HeapObj::Io(_)) => Some((false, None)),
                _ => None,
            },
            _ => None,
        },
        Some(HeapObj::ScalarCell(inner)) => classify_filetest_fh(vm, *inner),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn eval_file_test_l_on_fh(vm: &mut Vm, operand: Value, fh_name: Option<String>) -> Value {
    let warn_on = vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap)
        || (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::IO) != 0;
    if warn_on {
        let w = if let Some(name) = fh_name {
            format!(
                "-l on filehandle {} at {} line {}.\n",
                name,
                vm.current_file(),
                vm.current_line()
            )
        } else {
            vm.err_at_cur("-l on filehandle")
        };
        let saved_list = std::mem::take(&mut vm.list_buf);
        let saved_lw = vm.list_written;
        let _ = vm.emit_runtime_warning(w);
        vm.list_buf = saved_list;
        vm.list_written = saved_lw;
    }
    let path = if !vm.overloads.is_empty() && vm.is_overloaded(operand) {
        vm.overload_to_perl_string(operand).unwrap_or_default()
    } else {
        operand.to_perl_string(&vm.heap, &vm.interner).into_owned()
    };
    let sv = vm.heap.alloc_str(path);
    let r = eval_file_test_core(vm, 'l', sv);
    vm.heap.release(sv);
    r
}

#[inline(never)]
pub fn eval_file_test(vm: &mut Vm, flag: char, operand: Value) -> Value {
    if is_underscore_handle(vm, operand) {
        let prev_ov = vm
            .ext_state::<LastStatCache>(EXT_LAST_STAT)
            .and_then(|c| c.last_overloaded_obj);
        if let Some(prev_obj) = prev_ov {
            if let Some(h) = find_filetest_overload(vm, prev_obj, "-X") {
                return invoke_filetest_x_overload(vm, prev_obj, h, flag);
            }
        }
    } else if !vm.overloads.is_empty() && vm.is_overloaded(operand) {
        if let Some(h) = find_filetest_overload(vm, operand, "-X") {
            let cache = vm.ext_state_mut::<LastStatCache>(EXT_LAST_STAT);
            cache.valid = false;
            cache.last_overloaded_obj = Some(operand);
            return invoke_filetest_x_overload(vm, operand, h, flag);
        }
        let fh_kind = classify_filetest_fh(vm, operand);
        let should_stringify = match fh_kind {
            None => true,
            // Blessed GLOB: only -l stringifies; all other ops test the handle
            Some((true, _)) => flag == 'l',
            // Blessed IO: -l, -t, -T, -B stringify; other ops test the handle
            Some((false, _)) => matches!(flag, 'l' | 't' | 'T' | 'B'),
        };
        if should_stringify {
            if let Ok(s) = vm.overload_to_perl_string(operand) {
                let sv = vm.heap.alloc_str(s);
                let r = eval_file_test_core(vm, flag, sv);
                vm.heap.release(sv);
                return r;
            }
            return Value::UNDEF;
        }
    }

    if flag == 'l' && !is_underscore_handle(vm, operand) {
        if let Some((_, fh_name)) = classify_filetest_fh(vm, operand) {
            return eval_file_test_l_on_fh(vm, operand, fh_name);
        }
    }

    eval_file_test_core(vm, flag, operand)
}

#[cold]
#[inline(never)]
fn croak_from_filetest(vm: &mut Vm, msg: String) {
    if vm.try_stack.last().is_some_and(|tf| tf.frame_depth == vm.frames.len()) {
        if let Some(tf) = vm.try_stack.pop() {
            let err_val = vm.heap.alloc_str(msg);
            vm.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, err_val);
            vm.unwind_eval_regs(&tf);
            vm.local_marks.truncate(tf.local_marks_len);
            vm.restore_locals_to(tf.local_undo_mark);
            vm.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, err_val);
            vm.heap.release(err_val);
            if let Some(cur_base) = vm.frames.last().map(|f| f.base_reg) {
                if tf.dst_reg != crate::bytecode::Reg::MAX {
                    vm.set_reg_owned(cur_base, tf.dst_reg, Value::UNDEF);
                }
            }
            if let Some(frame) = vm.frames.last_mut() {
                frame.ip = tf.catch_ip;
            }
        }
    } else {
        set_os_errno(vm, 9);
    }
}

#[inline(never)]
fn eval_file_test_core(vm: &mut Vm, flag: char, operand: Value) -> Value {
    if flag == 't' {
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        {
            use std::io::IsTerminal;
            const TIOCGWINSZ_REQ: usize = crate::platform::TIOCGWINSZ;
            let io_id_opt = if is_underscore_handle(vm, operand) {
                vm.ext_state::<LastStatCache>(EXT_LAST_STAT)
                    .and_then(|b| if b.valid { b.last_io_id } else { None })
            } else if operand.is_undef() {
                vm.get_std_io(SymId::STDIN)
            } else {
                resolve_io_id_ext(vm, operand)
            };
            if let Some(io_id) = io_id_opt {
                if !is_underscore_handle(vm, operand) {
                    let _ = do_stat_resolve(vm, Value::from_heap(io_id), false, false, true);
                }
                let tty_check = match vm.heap.get(io_id) {
                    Some(HeapObj::Io(io)) => match &io.inner {
                        IoInner::File(f) => Some(f.is_terminal()),
                        IoInner::ReadBuf(r) => Some(r.get_ref().is_terminal()),
                        _ => io.fileno().filter(|&fd| fd >= 0).map(|fd| {
                            let mut ws = [0u8; 8];
                            vm.sysops
                                .ioctl(fd, TIOCGWINSZ_REQ, IoctlArg::Buf(&mut ws))
                                .is_ok()
                        }),
                    },
                    _ => None,
                };
                if let Some(is_tty) = tty_check {
                    return if is_tty {
                        Value::ONE
                    } else {
                        vm.heap.alloc_str(String::new())
                    };
                }
            }
            set_os_errno(vm, 9);
            return Value::UNDEF;
        }
        #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
        {
            set_os_errno(vm, 9);
            return Value::UNDEF;
        }
    }

    let is_lstat = flag == 'l';
    let is_tb = flag == 'T' || flag == 'B';
    let used_underscore = is_underscore_handle(vm, operand);
    let (fields, path_opt, io_id_opt) = match do_stat_resolve(vm, operand, is_lstat, is_tb, true) {
        StatOutcome::Ok {
            fields,
            path,
            io_id,
        } => (fields, path, io_id),
        StatOutcome::Croak(msg) => {
            croak_from_filetest(vm, msg);
            return Value::UNDEF;
        }
        StatOutcome::Err(eno) => {
            set_os_errno(vm, eno);
            return Value::UNDEF;
        }
    };

    let mode = fields[2] as u32;
    let uid = fields[4] as u32;
    let size = fields[7];
    let atime = fields[8];
    let mtime = fields[9];
    let ctime = fields[10];
    let ftype = mode & 0o170000;

    match flag {
        'e' => Value::ONE,
        'f' => if ftype == 0o100000 { Value::ONE } else { vm.heap.alloc_str(String::new()) },
        'd' => if ftype == 0o040000 { Value::ONE } else { vm.heap.alloc_str(String::new()) },
        'l' => if ftype == 0o120000 { Value::ONE } else { vm.heap.alloc_str(String::new()) },
        'z' => if size == 0 { Value::ONE } else { vm.heap.alloc_str(String::new()) },
        's' => Value::from_i64(size, &mut vm.heap),
        'r' | 'R' => {
            #[cfg(unix)]
            {
                if mode & 0o444 != 0 { Value::ONE } else { vm.heap.alloc_str(String::new()) }
            }
            #[cfg(not(unix))]
            {
                Value::ONE
            }
        }
        'w' | 'W' => {
            if mode & 0o222 != 0 { Value::ONE } else { vm.heap.alloc_str(String::new()) }
        }
        'x' | 'X' => {
            #[cfg(unix)]
            {
                if mode & 0o111 != 0 { Value::ONE } else { vm.heap.alloc_str(String::new()) }
            }
            #[cfg(not(unix))]
            {
                if (mode & 0o111 != 0)
                    || path_opt.as_deref().is_some_and(|p| {
                        let low = p.to_ascii_lowercase();
                        low.ends_with(".exe")
                            || low.ends_with(".bat")
                            || low.ends_with(".cmd")
                            || low.ends_with(".com")
                    })
                {
                    Value::ONE
                } else {
                    vm.heap.alloc_str(String::new())
                }
            }
        }
        'M' | 'A' | 'C' => {
            let basetime_sym = vm.interner.intern("^T");
            let bt_val = vm.get_global_scalar(SymId::MAIN, basetime_sym);
            let now = if bt_val.is_defined(&vm.heap) {
                bt_val.to_f64(&vm.heap)
            } else {
                let secs = crate::platform::unix_time_secs_f64() as i64;
                vm.set_global_scalar(SymId::MAIN, basetime_sym, Value::from_i48_unchecked(secs));
                secs as f64
            };
            let ts = match flag {
                'M' => mtime,
                'A' => atime,
                _ => ctime,
            };
            Value::from_f64((now - ts as f64) / 86400.0)
        }
        'p' | 'S' | 'b' | 'c' | 'u' | 'g' | 'k' => {
            #[cfg(unix)]
            {
                let hit = match flag {
                    'p' => ftype == 0o010000,
                    'S' => ftype == 0o140000,
                    'b' => ftype == 0o060000,
                    'c' => ftype == 0o020000,
                    'u' => (mode & 0o4000) != 0,
                    'g' => (mode & 0o2000) != 0,
                    'k' => (mode & 0o1000) != 0,
                    _ => false,
                };
                if hit { Value::ONE } else { vm.heap.alloc_str(String::new()) }
            }
            #[cfg(not(unix))]
            {
                vm.heap.alloc_str(String::new())
            }
        }
        'o' | 'O' => {
            #[cfg(unix)]
            {
                let target_uid = if flag == 'o' {
                    vm.sysops.geteuid()
                } else {
                    vm.sysops.getuid()
                };
                let target_uid = match target_uid {
                    Ok(u) => u,
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        return Value::UNDEF;
                    }
                };
                if uid == target_uid {
                    Value::ONE
                } else {
                    vm.heap.alloc_str(String::new())
                }
            }
            #[cfg(not(unix))]
            {
                let _ = uid;
                Value::ONE
            }
        }
        'T' | 'B' => {
            if ftype == 0o040000 {
                // Directory is -B and not -T
                return if flag == 'B' { Value::ONE } else { vm.heap.alloc_str(String::new()) };
            }
            let sample_res: Result<Vec<u8>, i32> = if let Some(io_id) = io_id_opt {
                #[cfg(all(unix, not(target_arch = "wasm32")))]
                {
                    use std::os::unix::fs::FileExt;
                    let pos_opt = match vm.heap.get_mut(io_id) {
                        Some(HeapObj::Io(io)) => io.tell_pos().ok(),
                        _ => None,
                    };
                    if let Some(pos) = pos_opt {
                        let mut invalidate_cache = false;
                        let out = match vm.heap.get(io_id) {
                            Some(HeapObj::Io(io)) => match &io.inner {
                                IoInner::File(f) => {
                                    let same_file = if used_underscore {
                                        f.metadata()
                                            .map(|m| m.dev() as i64 == fields[0] && m.ino() as i64 == fields[1])
                                            .unwrap_or(false)
                                    } else {
                                        true
                                    };
                                    if !same_file {
                                        invalidate_cache = true;
                                        Err(9)
                                    } else {
                                        let mut buf = [0u8; 512];
                                        match f.read_at(&mut buf, pos as u64) {
                                            Ok(n) => Ok(buf[..n].to_vec()),
                                            Err(_) => Ok(Vec::new()),
                                        }
                                    }
                                }
                                IoInner::ReadBuf(r) => {
                                    let f = r.get_ref();
                                    let same_file = if used_underscore {
                                        f.metadata()
                                            .map(|m| m.dev() as i64 == fields[0] && m.ino() as i64 == fields[1])
                                            .unwrap_or(false)
                                    } else {
                                        true
                                    };
                                    if !same_file {
                                        invalidate_cache = true;
                                        Err(9)
                                    } else {
                                        let mut buf = [0u8; 512];
                                        match f.read_at(&mut buf, pos as u64) {
                                            Ok(n) => Ok(buf[..n].to_vec()),
                                            Err(_) => Ok(Vec::new()),
                                        }
                                    }
                                }
                                IoInner::InMemoryRead(c) | IoInner::InMemoryRw(c, _) => {
                                    let slice = c.get_ref();
                                    let start = (pos as usize).min(slice.len());
                                    let end = start.saturating_add(512).min(slice.len());
                                    Ok(slice[start..end].to_vec())
                                }
                                _ => {
                                    if !io.name.is_empty()
                                        && !io.name.starts_with('<')
                                        && !io.name.starts_with("fd(")
                                    {
                                        match vm.sysops.open_file(
                                            Path::new(&io.name),
                                            FileOpenOptions { read: true, ..Default::default() },
                                        ) {
                                            Ok(f) => {
                                                let mut buf = [0u8; 512];
                                                match f.read_at(&mut buf, pos as u64) {
                                                    Ok(n) => Ok(buf[..n].to_vec()),
                                                    Err(_) => Ok(Vec::new()),
                                                }
                                            }
                                            Err(_) => Ok(Vec::new()),
                                        }
                                    } else {
                                        Ok(Vec::new())
                                    }
                                }
                            },
                            _ => Err(9),
                        };
                        if invalidate_cache {
                            vm.ext_state_mut::<LastStatCache>(EXT_LAST_STAT).valid = false;
                        }
                        out
                    } else {
                        *vm.ext_state_mut::<LastStatCache>(EXT_LAST_STAT) = LastStatCache {
                            valid: false,
                            has_stat_type: true,
                            was_lstat: false,
                            errno: 9,
                            fields: [0; 13],
                            last_path: None,
                            last_io_id: None,
                            last_overloaded_obj: None,
                        };
                        Err(9)
                    }
                }
                #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
                {
                    let _ = io_id;
                    Err(9)
                }
            } else if let Some(ref p) = path_opt {
                use std::io::Read;
                match vm.sysops.open_file(
                    Path::new(p),
                    FileOpenOptions { read: true, ..Default::default() },
                ) {
                    Ok(mut f) => {
                        if used_underscore {
                            // Opening target via -T _ / -B _ switches stat cache away from lstat
                            vm.ext_state_mut::<LastStatCache>(EXT_LAST_STAT).was_lstat = false;
                        }
                        let mut buf = [0u8; 512];
                        match f.read(&mut buf) {
                            Ok(n) => Ok(buf[..n].to_vec()),
                            Err(e) => Err(e.raw_os_error().unwrap_or(5)),
                        }
                    }
                    Err(e) => Err(e.errno()),
                }
            } else {
                Ok(Vec::new())
            };
            let sample = match sample_res {
                Ok(b) => b,
                Err(eno) => {
                    set_os_errno(vm, eno);
                    return Value::UNDEF;
                }
            };
            if sample.is_empty() {
                // Empty file, EOF on handle, or /dev/null is BOTH -T and -B
                return Value::ONE;
            }
            let is_bin = sample.contains(&0)
                || sample
                    .iter()
                    .filter(|&&b| b < 7 || (b > 13 && b < 32) || b == 127)
                    .count()
                    * 3
                    > sample.len();
            let hit = if flag == 'B' { is_bin } else { !is_bin };
            if hit { Value::ONE } else { vm.heap.alloc_str(String::new()) }
        }
        _ => vm.heap.alloc_str(String::new()),
    }
}

#[cold]
#[inline(never)]
fn format_perl_g(f: f64, prec: usize, uppercase: bool, alt_form: bool, plus_sign: bool, space_sign: bool) -> String {
    let p = prec.max(1);
    if f.is_nan() {
        return "NaN".to_owned();
    }
    let sign = if f.is_sign_negative() {
        "-"
    } else if plus_sign {
        "+"
    } else if space_sign {
        " "
    } else {
        ""
    };
    if f.is_infinite() {
        return format!("{}Inf", sign);
    }
    let af = f.abs();
    let exp_str = format!("{:.prec$e}", af, prec = p - 1);
    let (mant_part, exp_val): (&str, i32) = if let Some(ep) = exp_str.find('e') {
        (&exp_str[..ep], exp_str[ep + 1..].parse().unwrap_or(0))
    } else {
        (exp_str.as_str(), 0)
    };
    if exp_val < -4 || exp_val >= (p as i32) {
        let mut mant = mant_part.to_owned();
        if !alt_form && mant.contains('.') {
            while mant.ends_with('0') {
                mant.pop();
            }
            if mant.ends_with('.') {
                mant.pop();
            }
        } else if alt_form && !mant.contains('.') {
            mant.push('.');
        }
        let e_ch = if uppercase { 'E' } else { 'e' };
        format!("{}{}{}{:+03}", sign, mant, e_ch, exp_val)
    } else {
        let frac_digits = ((p as i32) - 1 - exp_val).max(0) as usize;
        let mut s = format!("{:.prec$}", af, prec = frac_digits);
        if !alt_form && s.contains('.') {
            while s.ends_with('0') {
                s.pop();
            }
            if s.ends_with('.') {
                s.pop();
            }
        } else if alt_form && !s.contains('.') {
            s.push('.');
        }
        format!("{}{}", sign, s)
    }
}

#[inline(never)]
fn parse_checked_fmt_u64(bytes: &[u8], i: &mut usize) -> Result<Option<u64>, ()> {
    let start = *i;
    let mut val: u64 = 0;
    let mut overflow = false;
    while *i < bytes.len() && bytes[*i].is_ascii_digit() {
        let d = (bytes[*i] - b'0') as u64;
        match val.checked_mul(10).and_then(|v| v.checked_add(d)) {
            Some(nv) => val = nv,
            None => overflow = true,
        }
        *i += 1;
    }
    if *i == start {
        return Ok(None);
    }
    if overflow || val > (u64::MAX >> 2) {
        return Err(());
    }
    Ok(Some(val))
}

#[inline(never)]
fn format_int_with_prec(
    spec: char,
    val_u: u64,
    is_neg: bool,
    prec: Option<usize>,
    alt_form: bool,
    plus_sign: bool,
    space_sign: bool,
    max_str_bytes: usize,
) -> VmResult<String> {
    let mut digits = if val_u == 0 && prec == Some(0) {
        String::new()
    } else {
        match spec {
            'd' | 'i' | 'D' | 'u' | 'U' => val_u.to_string(),
            'x' => format!("{:x}", val_u),
            'X' => format!("{:X}", val_u),
            'o' | 'O' => format!("{:o}", val_u),
            'b' | 'B' => format!("{:b}", val_u),
            _ => val_u.to_string(),
        }
    };
    if let Some(p) = prec {
        if digits.len() < p {
            if p > max_str_bytes {
                return Err("Out of memory during sprintf\n".to_owned());
            }
            let pad = p - digits.len();
            let mut padded = String::new();
            padded
                .try_reserve(p)
                .map_err(|_| "Out of memory during sprintf\n".to_owned())?;
            for _ in 0..pad {
                padded.push('0');
            }
            padded.push_str(&digits);
            digits = padded;
        }
    }
    Ok(match spec {
        'd' | 'i' | 'D' => {
            let sign = if is_neg {
                "-"
            } else if plus_sign {
                "+"
            } else if space_sign {
                " "
            } else {
                ""
            };
            if sign.is_empty() {
                digits
            } else {
                format!("{}{}", sign, digits)
            }
        }
        'x' => {
            if alt_form && val_u != 0 {
                format!("0x{}", digits)
            } else {
                digits
            }
        }
        'X' => {
            if alt_form && val_u != 0 {
                format!("0X{}", digits)
            } else {
                digits
            }
        }
        'b' => {
            if alt_form && val_u != 0 {
                format!("0b{}", digits)
            } else {
                digits
            }
        }
        'B' => {
            if alt_form && val_u != 0 {
                format!("0B{}", digits)
            } else {
                digits
            }
        }
        'o' | 'O' => {
            if alt_form && !digits.starts_with('0') {
                format!("0{}", digits)
            } else {
                digits
            }
        }
        _ => digits,
    })
}

#[cold]
#[inline(never)]
fn format_nonfinite_sprintf(f: f64, plus_sign: bool, space_sign: bool) -> String {
    if f.is_nan() {
        "NaN".to_owned()
    } else if f.is_sign_negative() {
        "-Inf".to_owned()
    } else if plus_sign {
        "+Inf".to_owned()
    } else if space_sign {
        " Inf".to_owned()
    } else {
        "Inf".to_owned()
    }
}

#[inline(never)]
fn val_nonfinite_f64(vm: &Vm, val: Value) -> Option<f64> {
    if val.is_inline_int() || val.as_exact_i128(&vm.heap).is_some() {
        return None;
    }
    let f = val.to_f64(&vm.heap);
    if !f.is_finite() { Some(f) } else { None }
}

#[inline(never)]
fn format_padded_item(
    raw: &str,
    _spec: char,
    width: Option<usize>,
    left_align: bool,
    zero_pad: bool,
    max_str_bytes: usize,
    out: &mut String,
) -> VmResult<()> {
    if let Some(w) = width {
        let len = if raw.is_ascii() { raw.len() } else { raw.chars().count() };
        if len < w {
            let pad_len = w - len;
            let add = pad_len.saturating_add(raw.len());
            if out.len().saturating_add(add) > max_str_bytes {
                return Err("Out of memory during sprintf\n".to_owned());
            }
            out.try_reserve(add)
                .map_err(|_| "Out of memory during sprintf\n".to_owned())?;
            let is_inf_nan = matches!(raw, "Inf" | "-Inf" | "+Inf" | " Inf" | "NaN");
            if left_align {
                out.push_str(raw);
                for _ in 0..pad_len {
                    out.push(' ');
                }
            } else if zero_pad && !is_inf_nan {
                let prefix_len = if raw.starts_with("-0x")
                    || raw.starts_with("+0x")
                    || raw.starts_with(" 0x")
                    || raw.starts_with("-0X")
                    || raw.starts_with("+0X")
                    || raw.starts_with(" 0X")
                    || raw.starts_with("-0b")
                    || raw.starts_with("+0b")
                    || raw.starts_with(" 0b")
                    || raw.starts_with("-0B")
                    || raw.starts_with("+0B")
                    || raw.starts_with(" 0B")
                {
                    3
                } else if raw.starts_with("0x")
                    || raw.starts_with("0X")
                    || raw.starts_with("0b")
                    || raw.starts_with("0B")
                {
                    2
                } else if raw.starts_with('-') || raw.starts_with('+') || raw.starts_with(' ') {
                    1
                } else {
                    0
                };
                if prefix_len > 0 {
                    out.push_str(&raw[..prefix_len]);
                    for _ in 0..pad_len {
                        out.push('0');
                    }
                    out.push_str(&raw[prefix_len..]);
                } else {
                    for _ in 0..pad_len {
                        out.push('0');
                    }
                    out.push_str(raw);
                }
            } else {
                for _ in 0..pad_len {
                    out.push(' ');
                }
                out.push_str(raw);
            }
            return Ok(());
        }
    }
    if out.len().saturating_add(raw.len()) > max_str_bytes {
        return Err("Out of memory during sprintf\n".to_owned());
    }
    out.try_reserve(raw.len())
        .map_err(|_| "Out of memory during sprintf\n".to_owned())?;
    out.push_str(raw);
    Ok(())
}

/// Full classic Perl `sprintf` formatting (`%s`, `%d`, `%i`, `%u`, `%x`, `%X`, `%o`, `%b`, `%B`, `%f`, `%F`, `%e`, `%E`, `%g`, `%G`, `%a`, `%A`, `%c`, `%n`, `%vd`, `%%`, POSIX `%N$` and `*N$`).
#[cold]
#[inline(never)]
pub fn perl_sprintf(vm: &mut Vm, fmt: &str, args: &[Value]) -> VmResult<String> {
    perl_sprintf_op(vm, "sprintf", fmt, args).map(|(s, _)| s)
}

#[inline]
fn try_fast_sprintf_small_int(fmt: &[u8], n: u64) -> Option<Value> {
    let (base, pad_width, upper): (u64, usize, bool) = match fmt {
        [b'%', b'x'] => (16, 1, false),
        [b'%', b'X'] => (16, 1, true),
        [b'%', b'd'] | [b'%', b'u'] => (10, 1, false),
        [b'%', b'0', d @ b'1'..=b'6', b'x'] => (16, (d - b'0') as usize, false),
        [b'%', b'0', d @ b'1'..=b'6', b'X'] => (16, (d - b'0') as usize, true),
        _ => return None,
    };
    const HEX_LO: &[u8; 16] = b"0123456789abcdef";
    const HEX_HI: &[u8; 16] = b"0123456789ABCDEF";
    let digits = if upper { HEX_HI } else { HEX_LO };
    let mut rev = [0u8; 6];
    let mut len = 0usize;
    let mut v = n;
    loop {
        if len >= 6 {
            return None;
        }
        rev[len] = digits[(v % base) as usize];
        len += 1;
        v /= base;
        if v == 0 {
            break;
        }
    }
    let out_len = len.max(pad_width);
    if out_len > 6 {
        return None;
    }
    let mut out = [b'0'; 6];
    for i in 0..len {
        out[out_len - 1 - i] = rev[i];
    }
    // `out[..out_len]` is strictly ASCII digits/hex chars and `out_len <= 6`.
    let s = unsafe { std::str::from_utf8_unchecked(&out[..out_len]) };
    Value::from_small_str(s)
}

#[inline(never)]
fn perl_sprintf_op(vm: &mut Vm, op_name: &str, fmt: &str, args: &[Value]) -> VmResult<(String, bool)> {
    let bytes = fmt.as_bytes();
    let mut out = String::with_capacity(fmt.len() + 16);
    let mut i = 0usize;
    let mut arg_idx = 0usize;
    let mut max_used: usize = 0;
    let mut any_invalid = false;
    let mut used_explicit_pos = false;
    let mut consumed_tainted = false;
    let warn_on = vm.caller_warnings_mask(0) != 0;

    let overflow_err = |vm: &Vm| -> String {
        vm.err_at_cur_parts("Integer overflow in format string for ", op_name, "")
    };
    let max_pos_limit = (u64::MAX >> 2) as i128;

    while i < bytes.len() {
        if let Some(rel) = memchr::memchr(b'%', &bytes[i..]) {
            if rel > 0 {
                out.push_str(&fmt[i..i + rel]);
            }
            i += rel;
        } else {
            out.push_str(&fmt[i..]);
            break;
        }
        let spec_start = i;
        let saved_arg_idx = arg_idx;
        let saved_max_used = max_used;
        i += 1; // skip '%'
        if i >= bytes.len() {
            out.push('%');
            break;
        }
        if bytes[i] == b'%' {
            out.push('%');
            i += 1;
            continue;
        }

        let mut invalid_spec = false;

        // Optional POSIX positional parameter `N$`
        let mut explicit_arg_idx: Option<usize> = None;
        {
            let mut j = i;
            let num_res = parse_checked_fmt_u64(bytes, &mut j);
            if j > i && j < bytes.len() && bytes[j] == b'$' {
                match num_res {
                    Ok(Some(n)) if n >= 1 => {
                        explicit_arg_idx = Some((n - 1) as usize);
                        used_explicit_pos = true;
                        i = j + 1;
                    }
                    Ok(Some(0)) => {
                        invalid_spec = true;
                        i = j + 1;
                    }
                    _ => return Err(overflow_err(vm)),
                }
            }
        }

        let mut left_align = false;
        let mut zero_pad = false;
        let mut plus_sign = false;
        let mut space_sign = false;
        let mut alt_form = false;
        while i < bytes.len() {
            match bytes[i] {
                b'-' => left_align = true,
                b'0' => zero_pad = true,
                b'+' => plus_sign = true,
                b' ' => space_sign = true,
                b'#' => alt_form = true,
                _ => break,
            }
            i += 1;
        }

        // Check if `*` here is actually `*v` or `*N$v` (vector separator, NOT field width)
        let is_star_v = |pos: usize| -> bool {
            if pos >= bytes.len() || bytes[pos] != b'*' {
                return false;
            }
            let mut k = pos + 1;
            if k < bytes.len() && bytes[k] == b'v' {
                return true;
            }
            let dstart = k;
            while k < bytes.len() && bytes[k].is_ascii_digit() {
                k += 1;
            }
            k > dstart && k + 1 < bytes.len() && bytes[k] == b'$' && bytes[k + 1] == b'v'
        };

        // Vector flag `v`, `*v`, or `*N$v` (Perl grammar puts vector before width & precision)
        let mut vec_sep: Option<String> = None;
        if is_star_v(i) {
            i += 1; // skip '*'
            let mut s_pos: Option<usize> = None;
            let mut j = i;
            let num_res = parse_checked_fmt_u64(bytes, &mut j);
            if j > i && j < bytes.len() && bytes[j] == b'$' {
                match num_res {
                    Ok(Some(n)) if n >= 1 => {
                        s_pos = Some((n - 1) as usize);
                        used_explicit_pos = true;
                        i = j + 1;
                    }
                    Ok(Some(0)) => {
                        invalid_spec = true;
                        i = j + 1;
                    }
                    _ => return Err(overflow_err(vm)),
                }
            }
            i += 1; // skip 'v'
            let idx = if let Some(pi) = s_pos {
                pi
            } else {
                let c = arg_idx;
                arg_idx += 1;
                c
            };
            max_used = max_used.max(idx + 1);
            let sep_v = match args.get(idx).copied() {
                Some(v) => {
                    if vm.taint_mode != 0 && vm.is_value_tainted(v) {
                        consumed_tainted = true;
                    }
                    v
                }
                None => {
                    if warn_on {
                        let msg = vm.err_at_cur_parts("Missing argument in ", op_name, "");
                        let _ = vm.emit_runtime_warning(msg);
                    }
                    Value::UNDEF
                }
            };
            vec_sep = Some(sep_v.to_perl_string(&vm.heap, &vm.interner).into_owned());
        } else if i < bytes.len() && bytes[i] == b'v' {
            i += 1;
            vec_sep = Some(".".to_owned());
        }

        // Allow leading '0' right after 'v' (e.g. `%v02x`) as zero_pad
        if vec_sep.is_some() && i < bytes.len() && bytes[i] == b'0' {
            zero_pad = true;
            i += 1;
        }

        let mut width: Option<u64> = None;
        let mut width_from_star = false;
        if i < bytes.len() && bytes[i] == b'*' {
            width_from_star = true;
            i += 1;
            let mut w_pos: Option<usize> = None;
            let mut j = i;
            let num_res = parse_checked_fmt_u64(bytes, &mut j);
            if j > i && j < bytes.len() && bytes[j] == b'$' {
                match num_res {
                    Ok(Some(n)) if n >= 1 => {
                        w_pos = Some((n - 1) as usize);
                        used_explicit_pos = true;
                        i = j + 1;
                    }
                    Ok(Some(0)) => {
                        invalid_spec = true;
                        i = j + 1;
                    }
                    _ => return Err(overflow_err(vm)),
                }
            }
            if i < bytes.len() && bytes[i].is_ascii_digit() {
                invalid_spec = true;
            }
            if !invalid_spec {
                let idx = if let Some(pi) = w_pos {
                    pi
                } else {
                    let c = arg_idx;
                    arg_idx += 1;
                    c
                };
                max_used = max_used.max(idx + 1);
                if let Some(&v) = args.get(idx) {
                    if vm.taint_mode != 0 && vm.is_value_tainted(v) {
                        consumed_tainted = true;
                    }
                    let w128 = v
                        .as_exact_i128(&vm.heap)
                        .unwrap_or_else(|| v.to_i64(&vm.heap) as i128);
                    if w128 > max_pos_limit || w128 < -max_pos_limit {
                        return Err(overflow_err(vm));
                    }
                    if w128 < 0 {
                        left_align = true;
                        width = Some((-w128) as u64);
                    } else {
                        width = Some(w128 as u64);
                    }
                } else if warn_on {
                    let msg = vm.err_at_cur_parts("Missing argument in ", op_name, "");
                    let _ = vm.emit_runtime_warning(msg);
                }
            }
        } else if i < bytes.len() && bytes[i].is_ascii_digit() {
            match parse_checked_fmt_u64(bytes, &mut i) {
                Ok(Some(w)) => {
                    width = Some(w);
                }
                Ok(None) => {}
                Err(()) => return Err(overflow_err(vm)),
            }
        }

        let mut prec: Option<usize> = None;
        if !invalid_spec && i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'*' {
                i += 1;
                let mut p_pos: Option<usize> = None;
                let mut j = i;
                let num_res = parse_checked_fmt_u64(bytes, &mut j);
                if j > i && j < bytes.len() && bytes[j] == b'$' {
                    match num_res {
                        Ok(Some(n)) if n >= 1 => {
                            p_pos = Some((n - 1) as usize);
                            used_explicit_pos = true;
                            i = j + 1;
                        }
                        Ok(Some(0)) => {
                            invalid_spec = true;
                            i = j + 1;
                        }
                        _ => return Err(overflow_err(vm)),
                    }
                }
                if !invalid_spec {
                    let idx = if let Some(pi) = p_pos {
                        pi
                    } else {
                        let c = arg_idx;
                        arg_idx += 1;
                        c
                    };
                    max_used = max_used.max(idx + 1);
                    if let Some(&v) = args.get(idx) {
                        if vm.taint_mode != 0 && vm.is_value_tainted(v) {
                            consumed_tainted = true;
                        }
                        let p128 = v
                            .as_exact_i128(&vm.heap)
                            .unwrap_or_else(|| v.to_i64(&vm.heap) as i128);
                        if p128 > max_pos_limit || p128 < -max_pos_limit {
                            return Err(overflow_err(vm));
                        }
                        if p128 >= 0 {
                            prec = Some(p128 as usize);
                        }
                    } else if warn_on {
                        let msg = vm.err_at_cur_parts("Missing argument in ", op_name, "");
                        let _ = vm.emit_runtime_warning(msg);
                    }
                }
            } else {
                match parse_checked_fmt_u64(bytes, &mut i) {
                    Ok(Some(p)) => {
                        if p > (i32::MAX as u64) {
                            return Err(overflow_err(vm));
                        }
                        prec = Some(p as usize);
                    }
                    Ok(None) => {
                        prec = Some(0);
                    }
                    Err(()) => return Err(overflow_err(vm)),
                }
            }
        }

        if !invalid_spec && vec_sep.is_none() && i < bytes.len() && bytes[i] == b'v' {
            i += 1;
            vec_sep = Some(".".to_owned());
        }

        // Skip optional length modifiers (`l`, `h`, `q`, `L`, `j`, `z`, `t`, `V`)
        let mut had_h_mod = false;
        if !invalid_spec {
            while i < bytes.len()
                && matches!(
                    bytes[i],
                    b'l' | b'h' | b'q' | b'L' | b'j' | b'z' | b't' | b'V'
                )
            {
                if bytes[i] == b'h' {
                    had_h_mod = true;
                }
                i += 1;
            }
        }
        if i >= bytes.len() {
            max_used = saved_max_used;
            any_invalid = true;
            if warn_on {
                let msg = format!(
                    "Invalid conversion in {}: \"{}\" at {} line {}.\n",
                    op_name,
                    &fmt[spec_start..],
                    vm.current_file(),
                    vm.current_line()
                );
                let _ = vm.emit_runtime_warning(msg);
            }
            out.push_str(&fmt[spec_start..]);
            break;
        }
        let Some(spec) = fmt[i..].chars().next() else {
            break;
        };
        i += spec.len_utf8();

        if !invalid_spec && spec == '%' && vec_sep.is_none() {
            out.push('%');
            continue;
        }

        let is_valid_spec = if invalid_spec {
            false
        } else if had_h_mod && matches!(spec, 'f' | 'F' | 'e' | 'E' | 'g' | 'G' | 'a' | 'A') {
            false
        } else if vec_sep.is_some() {
            matches!(
                spec,
                'd' | 'i' | 'D' | 'u' | 'U' | 'x' | 'X' | 'o' | 'O' | 'b' | 'B'
            )
        } else {
            matches!(
                spec,
                's' | 'd' | 'i' | 'u' | 'x' | 'X' | 'o' | 'b' | 'B' | 'c' | 'f' | 'F' | 'e' | 'E'
                    | 'g' | 'G' | 'a' | 'A' | 'p' | 'n' | 'D' | 'U' | 'O'
            )
        };
        if !is_valid_spec {
            arg_idx = saved_arg_idx;
            max_used = saved_max_used;
            if vec_sep.is_some() && spec == '%' {
                i -= 1;
            } else if invalid_spec {
                while i < bytes.len()
                    && !matches!(
                        bytes[i],
                        b's' | b'd' | b'i' | b'u' | b'x' | b'X' | b'o' | b'b' | b'B' | b'c'
                            | b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' | b'p'
                            | b'n' | b'D' | b'U' | b'O' | b' ' | b'%'
                    )
                {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] != b' ' && bytes[i] != b'%' {
                    i += 1;
                }
            }
            any_invalid = true;
            if warn_on {
                let msg = format!(
                    "Invalid conversion in {}: \"{}\" at {} line {}.\n",
                    op_name,
                    &fmt[spec_start..i],
                    vm.current_file(),
                    vm.current_line()
                );
                let _ = vm.emit_runtime_warning(msg);
            }
            out.push_str(&fmt[spec_start..i]);
            continue;
        }

        let is_numeric_spec = matches!(
            spec,
            'd' | 'i' | 'D' | 'u' | 'U' | 'x' | 'X' | 'o' | 'O' | 'b' | 'B' | 'f' | 'F' | 'e'
                | 'E' | 'g' | 'G' | 'a' | 'A'
        );
        if let Some(w) = width {
            if w > (i32::MAX as u64) {
                if is_numeric_spec && !width_from_star {
                    return Err(vm.err_at("Numeric format result too large"));
                }
                return Err(overflow_err(vm));
            }
        }
        let width_usize = width.map(|w| w as usize);

        let target_idx = if let Some(pos) = explicit_arg_idx {
            pos
        } else {
            let c = arg_idx;
            arg_idx += 1;
            c
        };
        max_used = max_used.max(target_idx + 1);
        let val_opt = args.get(target_idx).copied();

        if spec == 'n' {
            let Some(val) = val_opt else {
                return Err(vm.err_at_cur_parts("Missing argument for %n in ", op_name, ""));
            };
            let count = out.chars().count() as i64;
            let cv = Value::from_i64(count, &mut vm.heap);
            vm.write_lvalue_target(val, cv)?;
            vm.heap.release(cv);
            continue;
        }

        let val = match val_opt {
            Some(v) => {
                if vm.taint_mode != 0 && vm.is_value_tainted(v) {
                    consumed_tainted = true;
                }
                v
            }
            None => {
                if warn_on {
                    let msg = vm.err_at_cur_parts("Missing argument in ", op_name, "");
                    let _ = vm.emit_runtime_warning(msg);
                }
                Value::UNDEF
            }
        };

        if let Some(sep) = vec_sep {
            let eff_zero_pad = zero_pad && prec.is_none();
            let bytes_mode = is_cur_bytes_mode(vm);
            let ver_nums = if bytes_mode {
                None
            } else {
                extract_version_components(vm, val)
            };
            if let Some(nums) = ver_nums {
                let mut first = true;
                for code in nums {
                    if !first {
                        out.push_str(&sep);
                    }
                    let item = format_int_with_prec(
                        spec,
                        code,
                        false,
                        prec,
                        alt_form,
                        plus_sign && first,
                        space_sign && first,
                        vm.budget.max_str_bytes,
                    )?;
                    first = false;
                    format_padded_item(&item, spec, width_usize, left_align, eff_zero_pad, vm.budget.max_str_bytes, &mut out)?;
                }
            } else if bytes_mode {
                let vs = val.to_perl_string(&vm.heap, &vm.interner);
                let is_u8 = crate::stdlib::is_utf8_flagged(vm, val)
                    || vs.chars().any(|c| (c as u32) > 0xFF);
                let raw_bytes = perl_str_to_raw_bytes(&vs, is_u8);
                let mut first = true;
                for b in raw_bytes {
                    if !first {
                        out.push_str(&sep);
                    }
                    let item = format_int_with_prec(
                        spec,
                        b as u64,
                        false,
                        prec,
                        alt_form,
                        plus_sign && first,
                        space_sign && first,
                        vm.budget.max_str_bytes,
                    )?;
                    first = false;
                    format_padded_item(&item, spec, width_usize, left_align, eff_zero_pad, vm.budget.max_str_bytes, &mut out)?;
                }
            } else {
                let vs = val.to_perl_string(&vm.heap, &vm.interner).into_owned();
                let mut first = true;
                if vs.contains(EXT_UTF8_PREFIX) {
                    let mut rest = vs.as_str();
                    while !rest.is_empty() {
                        if let Some((cp, blen)) = parse_ext_utf8_sentinel(rest) {
                            if (0xDC80..=0xDCFF).contains(&cp) {
                                let mut bad_bytes = Vec::new();
                                while let Some((bcp, bblen)) = parse_ext_utf8_sentinel(rest) {
                                    if (0xDC80..=0xDCFF).contains(&bcp) {
                                        bad_bytes.push((bcp - 0xDC00) as u8);
                                        rest = &rest[bblen..];
                                    } else {
                                        break;
                                    }
                                }
                                let mut bpos = 0usize;
                                while let Some(dcp) = decode_one_perl_utf8(vm, &bad_bytes, &mut bpos) {
                                    if !first {
                                        out.push_str(&sep);
                                    }
                                    let item = format_int_with_prec(
                                        spec,
                                        dcp,
                                        false,
                                        prec,
                                        alt_form,
                                        plus_sign && first,
                                        space_sign && first,
                                        vm.budget.max_str_bytes,
                                    )?;
                                    first = false;
                                    format_padded_item(&item, spec, width_usize, left_align, eff_zero_pad, vm.budget.max_str_bytes, &mut out)?;
                                }
                            } else {
                                rest = &rest[blen..];
                                if !first {
                                    out.push_str(&sep);
                                }
                                let item = format_int_with_prec(
                                    spec,
                                    cp,
                                    false,
                                    prec,
                                    alt_form,
                                    plus_sign && first,
                                    space_sign && first,
                                    vm.budget.max_str_bytes,
                                )?;
                                first = false;
                                format_padded_item(&item, spec, width_usize, left_align, eff_zero_pad, vm.budget.max_str_bytes, &mut out)?;
                            }
                        } else if let Some(ch) = rest.chars().next() {
                            rest = &rest[ch.len_utf8()..];
                            if !first {
                                out.push_str(&sep);
                            }
                            let item = format_int_with_prec(
                                spec,
                                ch as u64,
                                false,
                                prec,
                                alt_form,
                                plus_sign && first,
                                space_sign && first,
                                vm.budget.max_str_bytes,
                            )?;
                            first = false;
                            format_padded_item(&item, spec, width_usize, left_align, eff_zero_pad, vm.budget.max_str_bytes, &mut out)?;
                        } else {
                            break;
                        }
                    }
                } else {
                    for ch in vs.chars() {
                        if !first {
                            out.push_str(&sep);
                        }
                        let code = ch as u64;
                        let item = format_int_with_prec(
                            spec,
                            code,
                            false,
                            prec,
                            alt_form,
                            plus_sign && first,
                            space_sign && first,
                            vm.budget.max_str_bytes,
                        )?;
                        first = false;
                        format_padded_item(&item, spec, width_usize, left_align, eff_zero_pad, vm.budget.max_str_bytes, &mut out)?;
                    }
                }
            }
            continue;
        }

        if is_numeric_spec {
            let is_glob = val.deref_cell(&vm.heap).as_heap().is_some_and(|id| {
                matches!(vm.heap.get(id), Some(HeapObj::Glob(_)))
            });
            if is_glob {
                let num_warn = (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::NUMERIC) != 0
                    || vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap);
                if num_warn {
                    let gs = val.to_perl_string(&vm.heap, &vm.interner);
                    let mut pretty = String::with_capacity(gs.len());
                    for ch in gs.chars() {
                        let cp = ch as u32;
                        if cp >= 0x80 || cp < 0x20 || cp == 0x7F {
                            use std::fmt::Write;
                            let _ = write!(pretty, "\\x{{{:x}}}", cp);
                        } else {
                            pretty.push(ch);
                        }
                    }
                    let msg = format!(
                        "Argument \"{}\" isn't numeric in {} at {} line {}.\n",
                        pretty,
                        op_name,
                        vm.current_file(),
                        vm.current_line()
                    );
                    let _ = vm.emit_runtime_warning(msg);
                }
            }
        }

        let is_int_spec = matches!(
            spec,
            'd' | 'i' | 'D' | 'u' | 'U' | 'x' | 'X' | 'o' | 'O' | 'b' | 'B'
        );
        let eff_zero_pad = if is_int_spec && prec.is_some() {
            false
        } else {
            zero_pad
        };

        let raw = match spec {
            's' => {
                let mut s = val.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if let Some(p) = prec {
                    if s.is_ascii() {
                        s.truncate(p);
                    } else {
                        s = s.chars().take(p).collect();
                    }
                }
                s
            }
            'd' | 'i' | 'D' => {
                if let Some(f) = val_nonfinite_f64(vm, val) {
                    format_nonfinite_sprintf(f, plus_sign, space_sign)
                } else {
                    let n = val.to_i64(&vm.heap);
                    let is_neg = n < 0;
                    let abs_u = n.unsigned_abs();
                    format_int_with_prec(spec, abs_u, is_neg, prec, alt_form, plus_sign, space_sign, vm.budget.max_str_bytes)?
                }
            }
            'u' | 'U' | 'x' | 'X' | 'o' | 'O' | 'b' | 'B' => {
                if let Some(f) = val_nonfinite_f64(vm, val) {
                    format_nonfinite_sprintf(f, plus_sign, space_sign)
                } else {
                    let n = val.to_u64(&vm.heap);
                    format_int_with_prec(spec, n, false, prec, alt_form, false, false, vm.budget.max_str_bytes)?
                }
            }
            'c' => {
                if let Some(f) = val_nonfinite_f64(vm, val) {
                    let label = if f.is_nan() {
                        "NaN"
                    } else if f.is_sign_negative() {
                        "-Inf"
                    } else {
                        "Inf"
                    };
                    return Err(vm.err_at_cur_parts("Cannot printf ", label, " with 'c'"));
                }
                let code = val.to_i64(&vm.heap) as u32;
                char::from_u32(code).map(|c| c.to_string()).unwrap_or_default()
            }
            'f' | 'F' => {
                let f = val.to_f64(&vm.heap);
                if !f.is_finite() {
                    format_nonfinite_sprintf(f, plus_sign, space_sign)
                } else {
                    let p = prec.unwrap_or(6);
                    if p > 1_000_000 {
                        return Err(vm.err_at("Numeric format result too large"));
                    }
                    let sign = if f >= 0.0 && !f.is_sign_negative() {
                        if plus_sign { "+" } else if space_sign { " " } else { "" }
                    } else {
                        ""
                    };
                    let mut s = format!("{}{:.prec$}", sign, f, prec = p);
                    if alt_form && p == 0 && !s.contains('.') {
                        s.push('.');
                    }
                    s
                }
            }
            'e' | 'E' => {
                let f = val.to_f64(&vm.heap);
                if !f.is_finite() {
                    format_nonfinite_sprintf(f, plus_sign, space_sign)
                } else {
                    let p = prec.unwrap_or(6);
                    if p > 1_000_000 {
                        return Err(vm.err_at("Numeric format result too large"));
                    }
                    let sign = if f >= 0.0 && !f.is_sign_negative() {
                        if plus_sign { "+" } else if space_sign { " " } else { "" }
                    } else {
                        ""
                    };
                    let s = format!("{}{:.prec$e}", sign, f, prec = p);
                    let s = if spec == 'E' { s.to_uppercase() } else { s };
                    if let Some(ep) = s.find(|c| c == 'e' || c == 'E') {
                        let e_ch = &s[ep..ep + 1];
                        let exp_i: i32 = s[ep + 1..].parse().unwrap_or(0);
                        let dot = if alt_form && p == 0 && !s[..ep].contains('.') { "." } else { "" };
                        format!("{}{}{}{:+03}", &s[..ep], dot, e_ch, exp_i)
                    } else {
                        s
                    }
                }
            }
            'a' | 'A' => {
                let f = val.to_f64(&vm.heap);
                if !f.is_finite() {
                    format_nonfinite_sprintf(f, plus_sign, space_sign)
                } else {
                    if let Some(p) = prec {
                        if p > 1_000_000 {
                            return Err(vm.err_at("Numeric format result too large"));
                        }
                    }
                    let s = format_hex_float(f, prec, alt_form, plus_sign, space_sign, vm.budget.max_str_bytes)?;
                    if spec == 'A' { s.to_uppercase() } else { s }
                }
            }
            'p' => {
                let addr: u64 = val
                    .as_heap()
                    .map(|id| (id.0 as u64 + 1) << 4)
                    .unwrap_or_else(|| val.to_i64(&vm.heap) as u64);
                if alt_form {
                    format!("0x{:x}", addr)
                } else {
                    format!("{:x}", addr)
                }
            }
            'g' | 'G' => {
                let f = val.to_f64(&vm.heap);
                if !f.is_finite() {
                    format_nonfinite_sprintf(f, plus_sign, space_sign)
                } else {
                    let p = prec.unwrap_or(6);
                    if p > 1_000_000 {
                        return Err(vm.err_at("Numeric format result too large"));
                    }
                    format_perl_g(f, p, spec == 'G', alt_form, plus_sign, space_sign)
                }
            }
            _ => unreachable!(),
        };

        if let Some(w) = width_usize {
            if w > 10_000_000 {
                return Err(overflow_err(vm));
            }
        }
        format_padded_item(&raw, spec, width_usize, left_align, eff_zero_pad, vm.budget.max_str_bytes, &mut out)?;
    }

    if warn_on && !any_invalid && !used_explicit_pos && max_used < args.len() {
        let msg = vm.err_at_cur_parts("Redundant argument in ", op_name, "");
        let _ = vm.emit_runtime_warning(msg);
    }

    Ok((out, consumed_tainted))
}

#[cold]
#[inline(never)]
fn format_hex_float(
    f: f64,
    prec: Option<usize>,
    alt_form: bool,
    plus_sign: bool,
    space_sign: bool,
    max_str_bytes: usize,
) -> VmResult<String> {
    let sign = if f.is_sign_negative() {
        "-"
    } else if plus_sign {
        "+"
    } else if space_sign {
        " "
    } else {
        ""
    };
    if f.is_nan() {
        return Ok(format!("{}NaN", if f.is_sign_negative() { "" } else { sign }));
    }
    if f.is_infinite() {
        return Ok(format!("{}Inf", sign));
    }
    let bits = f.to_bits();
    let raw_exp = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & 0x000f_ffff_ffff_ffff;
    if raw_exp == 0 && frac == 0 {
        if let Some(p) = prec {
            if p == 0 {
                return Ok(format!("{}0x0{}p+0", sign, if alt_form { "." } else { "" }));
            }
            if p > max_str_bytes {
                return Err("Out of memory during sprintf\n".to_owned());
            }
            let mut zeros = String::new();
            zeros
                .try_reserve(p)
                .map_err(|_| "Out of memory during sprintf\n".to_owned())?;
            for _ in 0..p {
                zeros.push('0');
            }
            return Ok(format!("{}0x0.{}p+0", sign, zeros));
        }
        return Ok(format!("{}0x0{}p+0", sign, if alt_form { "." } else { "" }));
    }
    let (mut lead, mut exp, mut mant) = if raw_exp == 0 {
        // Subnormal: normalize to 1.xxx or keep 0.xxx? Perl 5 normalizes IEEE-754 doubles to 0x1.xxxp-1022..
        let lz = frac.leading_zeros() - 12; // 0..51
        let shift = lz + 1;
        let norm_frac = (frac << shift) & 0x000f_ffff_ffff_ffff;
        (1u64, -1022 - (shift as i32), norm_frac)
    } else {
        (1u64, raw_exp - 1023, frac)
    };
    let mut digits = [0u8; 13];
    for (k, d) in digits.iter_mut().enumerate() {
        *d = ((mant >> (48 - k * 4)) & 0xf) as u8;
    }
    let _ = &mut mant;
    if let Some(p) = prec {
        if p < 13 {
            // Round to nearest, ties to even at hex digit p
            let next_nib = digits[p];
            let tail_nonzero = digits[p + 1..].iter().any(|&d| d != 0);
            let last_odd = if p == 0 { (lead & 1) != 0 } else { (digits[p - 1] & 1) != 0 };
            let round_up = next_nib > 8 || (next_nib == 8 && (tail_nonzero || last_odd));
            if round_up {
                let mut carry = 1u8;
                for idx in (0..p).rev() {
                    let s = digits[idx] + carry;
                    if s >= 16 {
                        digits[idx] = s - 16;
                        carry = 1;
                    } else {
                        digits[idx] = s;
                        carry = 0;
                        break;
                    }
                }
                if carry != 0 {
                    lead += 1;
                    if lead >= 2 {
                        lead = 1;
                        exp += 1;
                    }
                }
            }
        }
        if p == 0 {
            return Ok(format!(
                "{}0x{}{}p{:+}",
                sign,
                lead,
                if alt_form { "." } else { "" },
                exp
            ));
        }
        if p > max_str_bytes {
            return Err("Out of memory during sprintf\n".to_owned());
        }
        let mut frac_s = String::new();
        frac_s
            .try_reserve(p)
            .map_err(|_| "Out of memory during sprintf\n".to_owned())?;
        for k in 0..p.min(13) {
            frac_s.push(char::from_digit(digits[k] as u32, 16).unwrap_or('0'));
        }
        for _ in 13..p {
            frac_s.push('0');
        }
        return Ok(format!("{}0x{}.{}p{:+}", sign, lead, frac_s, exp));
    }
    let mut end = 13usize;
    while end > 0 && digits[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        Ok(format!(
            "{}0x{}{}p{:+}",
            sign,
            lead,
            if alt_form { "." } else { "" },
            exp
        ))
    } else {
        let frac_s: String = digits[..end]
            .iter()
            .map(|&d| char::from_digit(d as u32, 16).unwrap_or('0'))
            .collect();
        Ok(format!("{}0x{}.{}p{:+}", sign, lead, frac_s, exp))
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum PackEndian {
    Native,
    Big,
    Little,
}

#[inline(never)]
fn find_matching_paren(chars: &[char], open_pos: usize) -> usize {
    let mut depth = 1usize;
    let mut i = open_pos;
    while i < chars.len() {
        match chars[i] {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    chars.len()
}

#[cold]
#[inline(never)]
fn is_pack_warning_enabled(vm: &Vm) -> bool {
    let wmask = vm.caller_warnings_mask(0);
    if (wmask & crate::bytecode::warn_flags::MISC) != 0
        && (wmask & crate::bytecode::warn_flags::MISC_OFF) == 0
    {
        return true;
    }
    let wflag = vm
        .get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG)
        .is_truthy(&vm.heap);
    let Some(wsym) = vm.interner.get("warnings") else {
        return wflag;
    };
    let classify = |b: &crate::bytecode::CompiledSub| -> Option<bool> {
        for op in &b.ops {
            if let crate::bytecode::Op::UseModule {
                negated,
                mod_sym,
                has_args,
            } = *op
            {
                if mod_sym == wsym {
                    if !has_args
                        || b.const_strs
                            .iter()
                            .any(|s| matches!(s.as_str(), "pack" | "misc" | "all"))
                    {
                        return Some(!negated);
                    }
                }
            }
        }
        None
    };
    eval_hint_pragma_at_callsite(vm, wflag, classify)
}

#[cold]
#[inline(never)]
fn emit_pack_warning(vm: &mut Vm, msg: &str) {
    if is_pack_warning_enabled(vm) {
        let full = vm.err_at(msg);
        let _ = vm.emit_runtime_warning(full);
    }
}

#[inline(never)]
fn pack_type_allows_endian(ch: char) -> bool {
    matches!(
        ch,
        's' | 'S' | 'i' | 'I' | 'l' | 'L' | 'q' | 'Q' | 'j' | 'J' | 'f' | 'F' | 'd' | 'D' | 'p'
            | 'P' | '('
    )
}

#[inline(never)]
fn parse_pack_mods_checked(
    vm: &mut Vm,
    op_name: &str,
    ch: char,
    chars: &[char],
    i: &mut usize,
    group_endian: PackEndian,
) -> VmResult<(PackEndian, bool)> {
    let allow_endian = pack_type_allows_endian(ch);
    let allow_bang = matches!(
        ch,
        's' | 'S' | 'i' | 'I' | 'l' | 'L' | 'n' | 'N' | 'v' | 'V' | 'x' | 'X' | '.' | '@'
    );
    let mut end = PackEndian::Native;
    let mut saw_lt = false;
    let mut saw_gt = false;
    let mut bang = false;
    while *i < chars.len() {
        match chars[*i] {
            '>' => {
                if !allow_endian {
                    return Err(vm.err_at(&format!(
                        "'>' allowed only after types sSiIlLqQjJfFdDpP( in {}",
                        op_name
                    )));
                }
                if saw_lt {
                    return Err(vm.err_at(&format!(
                        "Can't use both '<' and '>' after type '{}' in {}",
                        ch, op_name
                    )));
                }
                if group_endian == PackEndian::Little {
                    return Err(vm.err_at(&format!(
                        "Can't use '>' in a group with different byte-order in {}",
                        op_name
                    )));
                }
                if saw_gt {
                    emit_pack_warning(
                        vm,
                        &format!("Duplicate modifier '>' after '{}' in {}", ch, op_name),
                    );
                }
                saw_gt = true;
                end = PackEndian::Big;
                *i += 1;
            }
            '<' => {
                if !allow_endian {
                    return Err(vm.err_at(&format!(
                        "'<' allowed only after types sSiIlLqQjJfFdDpP( in {}",
                        op_name
                    )));
                }
                if saw_gt {
                    return Err(vm.err_at(&format!(
                        "Can't use both '<' and '>' after type '{}' in {}",
                        ch, op_name
                    )));
                }
                if group_endian == PackEndian::Big {
                    return Err(vm.err_at(&format!(
                        "Can't use '<' in a group with different byte-order in {}",
                        op_name
                    )));
                }
                if saw_lt {
                    emit_pack_warning(
                        vm,
                        &format!("Duplicate modifier '<' after '{}' in {}", ch, op_name),
                    );
                }
                saw_lt = true;
                end = PackEndian::Little;
                *i += 1;
            }
            '!' => {
                if !allow_bang {
                    return Err(vm.err_at(&format!(
                        "'!' allowed only after types sSiIlLnNvVxX.@ in {}",
                        op_name
                    )));
                }
                if bang {
                    emit_pack_warning(
                        vm,
                        &format!("Duplicate modifier '!' after '{}' in {}", ch, op_name),
                    );
                }
                bang = true;
                *i += 1;
            }
            _ => break,
        }
    }
    let eff = if end == PackEndian::Native {
        group_endian
    } else {
        end
    };
    Ok((eff, bang))
}

#[inline(never)]
fn parse_pack_mods(chars: &[char], i: &mut usize) -> (PackEndian, bool) {
    let mut end = PackEndian::Native;
    let mut bang = false;
    while *i < chars.len() {
        match chars[*i] {
            '>' => {
                end = PackEndian::Big;
                *i += 1;
            }
            '<' => {
                end = PackEndian::Little;
                *i += 1;
            }
            '!' => {
                bang = true;
                *i += 1;
            }
            _ => break,
        }
    }
    (end, bang)
}

#[cold]
#[inline(never)]
fn find_matching_bracket(chars: &[char], open_pos: usize) -> usize {
    let mut depth = 1usize;
    let mut i = open_pos;
    while i < chars.len() {
        match chars[i] {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    chars.len()
}

#[cold]
#[inline(never)]
fn pack_template_byte_len(vm: &Vm, chars: &[char], base_off: usize) -> VmResult<usize> {
    let mut i = 0usize;
    let mut len = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        i += 1;
        if ch.is_ascii_whitespace() {
            continue;
        }
        if ch == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '@' {
            return Err(vm.err_at("Within []-length '@' not allowed"));
        }
        if ch == '(' {
            let close = find_matching_paren(chars, i);
            let sub = &chars[i..close];
            i = (close + 1).min(chars.len());
            let _ = parse_pack_mods(chars, &mut i);
            let (_star, count) = parse_pack_count(vm, chars, &mut i)?;
            for _ in 0..count {
                let sub_len = pack_template_byte_len(vm, sub, base_off + len)?;
                len += sub_len;
            }
            continue;
        }
        let (_endian, is_bang) = parse_pack_mods(chars, &mut i);
        let (_star, count) = parse_pack_count(vm, chars, &mut i)?;
        match ch {
            'c' | 'C' | 'W' | 'a' | 'A' | 'Z' => len += count,
            's' | 'S' | 'n' | 'v' => len += 2 * count,
            'i' | 'I' => len += std::mem::size_of::<std::os::raw::c_int>() * count,
            'l' | 'L' => {
                let sz = if is_bang {
                    std::mem::size_of::<std::os::raw::c_long>()
                } else {
                    4
                };
                len += sz * count;
            }
            'N' | 'V' => len += 4 * count,
            'q' | 'Q' | 'j' | 'J' => len += 8 * count,
            'f' => len += 4 * count,
            'd' | 'F' | 'D' => len += 8 * count,
            'p' => len += std::mem::size_of::<usize>() * count,
            'P' => len += std::mem::size_of::<usize>(),
            'H' | 'h' => len += count.div_ceil(2),
            'B' | 'b' => len += count.div_ceil(8),
            'x' => {
                if is_bang {
                    if count > 1 {
                        let rem = (base_off + len) % count;
                        if rem != 0 {
                            len += count - rem;
                        }
                    }
                } else {
                    len += count;
                }
            }
            'X' => {
                if is_bang {
                    if count > 1 {
                        let rem = (base_off + len) % count;
                        len = len.saturating_sub(rem);
                    }
                } else {
                    len = len.saturating_sub(count);
                }
            }
            _ => {}
        }
    }
    Ok(len)
}

#[inline(never)]
fn parse_pack_count_with_flag(vm: &Vm, chars: &[char], i: &mut usize) -> VmResult<(bool, usize, bool)> {
    if *i < chars.len() && chars[*i] == '*' {
        *i += 1;
        return Ok((true, 1, true));
    }
    if *i < chars.len() && chars[*i] == '[' {
        let close = find_matching_bracket(chars, *i + 1);
        let inner = &chars[*i + 1..close];
        *i = (close + 1).min(chars.len());
        let mut s = 0;
        let mut e = inner.len();
        while s < e && inner[s].is_ascii_whitespace() {
            s += 1;
        }
        while e > s && inner[e - 1].is_ascii_whitespace() {
            e -= 1;
        }
        let trimmed = &inner[s..e];
        if trimmed.len() == 1 && trimmed[0] == '*' {
            return Ok((true, 1, true));
        }
        if let Some(&first) = trimmed.first() {
            if first.is_ascii_digit() {
                if !trimmed.iter().all(|c| c.is_ascii_digit()) {
                    return Err(vm.err_at("Malformed integer in []"));
                }
                let count = trimmed
                    .iter()
                    .collect::<String>()
                    .parse()
                    .unwrap_or(1);
                return Ok((false, count, true));
            }
        }
        return Ok((false, pack_template_byte_len(vm, trimmed, 0)?, true));
    }
    let start = *i;
    while *i < chars.len() && chars[*i].is_ascii_digit() {
        *i += 1;
    }
    if *i > start {
        let count = chars[start..*i]
            .iter()
            .collect::<String>()
            .parse()
            .unwrap_or(1);
        Ok((false, count, true))
    } else {
        Ok((false, 1, false))
    }
}

#[inline(never)]
fn parse_pack_count(vm: &Vm, chars: &[char], i: &mut usize) -> VmResult<(bool, usize)> {
    let (star, count, _) = parse_pack_count_with_flag(vm, chars, i)?;
    Ok((star, count))
}

#[inline(never)]
fn pack_arg_i128(vm: &mut Vm, ch: char, args: &[Value], ai: &mut usize) -> VmResult<i128> {
    let raw_val = args.get(*ai).copied().unwrap_or(Value::ZERO);
    *ai += 1;
    let mut val = raw_val;
    let mut val_owned = false;
    if !vm.overloads.is_empty() && vm.is_overloaded(val) {
        if let Some(res) = vm.call_unary_overload(val, "0+") {
            val = res?;
            val_owned = true;
        }
    }
    let result = if let Some(iv) = val.as_exact_i128(&vm.heap) {
        Ok(iv)
    } else {
        let f = val.to_f64(&vm.heap);
        if !f.is_finite() {
            let label = if f.is_nan() {
                "NaN"
            } else if f.is_sign_negative() {
                "-Inf"
            } else {
                "Inf"
            };
            if ch == 'w' {
                Err(vm.err_at_cur_parts("Cannot compress ", label, " in pack"))
            } else {
                Err(format!(
                    "Cannot pack {} with '{}' at {} line {}.\n",
                    label,
                    ch,
                    vm.current_file(),
                    vm.current_line()
                ))
            }
        } else {
            Ok(val.to_i64(&vm.heap) as i128)
        }
    };
    if val_owned {
        vm.heap.release(val);
    }
    result
}

#[inline(never)]
fn pack_int_for_len(ch: char, endian: PackEndian, len: usize, out: &mut Vec<u8>) {
    match ch {
        'C' | 'c' => out.push(len as u8),
        'n' => out.extend_from_slice(&(len as u16).to_be_bytes()),
        'N' => out.extend_from_slice(&(len as u32).to_be_bytes()),
        'v' => out.extend_from_slice(&(len as u16).to_le_bytes()),
        'V' => out.extend_from_slice(&(len as u32).to_le_bytes()),
        's' | 'S' => {
            let v = len as u16;
            match endian {
                PackEndian::Big => out.extend_from_slice(&v.to_be_bytes()),
                PackEndian::Little => out.extend_from_slice(&v.to_le_bytes()),
                PackEndian::Native => out.extend_from_slice(&v.to_ne_bytes()),
            }
        }
        'l' | 'L' | 'i' | 'I' => {
            let v = len as u32;
            match endian {
                PackEndian::Big => out.extend_from_slice(&v.to_be_bytes()),
                PackEndian::Little => out.extend_from_slice(&v.to_le_bytes()),
                PackEndian::Native => out.extend_from_slice(&v.to_ne_bytes()),
            }
        }
        'q' | 'Q' => {
            let v = len as u64;
            match endian {
                PackEndian::Big => out.extend_from_slice(&v.to_be_bytes()),
                PackEndian::Little => out.extend_from_slice(&v.to_le_bytes()),
                PackEndian::Native => out.extend_from_slice(&v.to_ne_bytes()),
            }
        }
        'w' => encode_ber(len as u128, out),
        'Z' => {
            out.extend_from_slice(len.to_string().as_bytes());
            out.push(0);
        }
        'a' | 'A' => {
            out.extend_from_slice(len.to_string().as_bytes());
        }
        _ => out.extend_from_slice(&(len as u32).to_be_bytes()),
    }
}

#[cold]
#[inline(never)]
fn uuencode_bytes(data: &[u8], line_bytes: usize, out: &mut Vec<u8>) {
    let chunk_size = if line_bytes < 3 {
        45
    } else {
        (line_bytes / 3).min(21) * 3
    };
    let enc = |b: u8| -> u8 {
        let v = b & 0x3F;
        if v == 0 { b'`' } else { v + 32 }
    };
    for chunk in data.chunks(chunk_size) {
        out.push(enc(chunk.len() as u8));
        let mut k = 0;
        while k < chunk.len() {
            let b0 = chunk[k];
            let b1 = if k + 1 < chunk.len() { chunk[k + 1] } else { 0 };
            let b2 = if k + 2 < chunk.len() { chunk[k + 2] } else { 0 };
            out.push(enc(b0 >> 2));
            out.push(enc(((b0 & 0x03) << 4) | (b1 >> 4)));
            out.push(enc(((b1 & 0x0F) << 2) | (b2 >> 6)));
            out.push(enc(b2 & 0x3F));
            k += 3;
        }
        out.push(b'\n');
    }
}

#[cold]
#[inline(never)]
fn uudecode_bytes(data: &[u8], pos: &mut usize, max_bytes: usize) -> VmResult<Vec<u8>> {
    let mut out = Vec::new();
    let dec = |b: u8| -> u8 { (b.wrapping_sub(32)) & 0x3F };
    while *pos < data.len() {
        let line_start = *pos;
        let mut line_end = line_start;
        while line_end < data.len() && data[line_end] != b'\n' {
            line_end += 1;
        }
        let mut slice_end = line_end;
        if slice_end > line_start && data[slice_end - 1] == b'\r' {
            slice_end -= 1;
        }
        *pos = if line_end < data.len() { line_end + 1 } else { data.len() };
        if line_start >= slice_end {
            continue;
        }
        let line = &data[line_start..slice_end];
        let count = dec(line[0]) as usize;
        if count == 0 {
            continue;
        }
        if out.len().saturating_add(count) > max_bytes {
            return Err("Out of memory during unpack\n".to_owned());
        }
        out.try_reserve(count)
            .map_err(|_| "Out of memory during unpack\n".to_owned())?;
        let mut p = 1usize;
        let mut written = 0usize;
        while written < count {
            let c0 = line.get(p).copied().map(dec).unwrap_or(0);
            let c1 = line.get(p + 1).copied().map(dec).unwrap_or(0);
            let c2 = line.get(p + 2).copied().map(dec).unwrap_or(0);
            let c3 = line.get(p + 3).copied().map(dec).unwrap_or(0);
            p += 4;
            if written < count {
                out.push((c0 << 2) | (c1 >> 4));
                written += 1;
            }
            if written < count {
                out.push((c1 << 4) | (c2 >> 2));
                written += 1;
            }
            if written < count {
                out.push((c2 << 6) | c3);
                written += 1;
            }
        }
    }
    Ok(out)
}

#[inline(never)]
fn pack_skip_ws_comments(chars: &[char], i: &mut usize) {
    while *i < chars.len() {
        if chars[*i].is_ascii_whitespace() {
            *i += 1;
        } else if chars[*i] == '#' {
            while *i < chars.len() && chars[*i] != '\n' {
                *i += 1;
            }
        } else {
            break;
        }
    }
}

#[inline(never)]
fn check_group_not_starting_with_count(vm: &Vm, sub: &[char]) -> VmResult<()> {
    let mut k = 0;
    pack_skip_ws_comments(sub, &mut k);
    if k < sub.len() && matches!(sub[k], '*' | '[' | '0'..='9') {
        return Err(vm.err_at("()-group starts with a count"));
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn utf8_char_prefix_byte_len(s: &str, char_count: usize) -> usize {
    if char_count == 0 {
        return 0;
    }
    s.char_indices()
        .nth(char_count)
        .map(|(bi, _)| bi)
        .unwrap_or(s.len())
}

#[cold]
#[inline(never)]
fn utf8_byte_to_char_idx(chars: &[char], start_char: usize, byte_delta: usize) -> usize {
    let mut acc = 0usize;
    let mut idx = start_char;
    while idx < chars.len() && acc < byte_delta {
        acc += chars[idx].len_utf8();
        idx += 1;
    }
    idx
}

#[inline(never)]
fn encode_ber(mut v: u128, out: &mut Vec<u8>) {
    if v == 0 {
        out.push(0);
        return;
    }
    let mut tmp = [0u8; 20];
    let mut len = 0usize;
    tmp[0] = (v & 0x7F) as u8;
    len += 1;
    v >>= 7;
    while v > 0 {
        tmp[len] = ((v & 0x7F) as u8) | 0x80;
        len += 1;
        v >>= 7;
    }
    for j in (0..len).rev() {
        out.push(tmp[j]);
    }
}

#[cold]
#[inline(never)]
fn encode_ber_decimal_str(digs: &str, out: &mut Vec<u8>) {
    let trimmed = digs.trim_start_matches('0');
    if trimmed.is_empty() {
        out.push(0);
        return;
    }
    let mut digits: Vec<u8> = trimmed.bytes().map(|b| b - b'0').collect();
    let mut ber_rev: Vec<u8> = Vec::new();
    while !digits.is_empty() {
        let mut rem: u32 = 0;
        let mut next: Vec<u8> = Vec::with_capacity(digits.len());
        for &d in &digits {
            let cur = rem * 10 + (d as u32);
            let q = (cur / 128) as u8;
            rem = cur % 128;
            if !next.is_empty() || q != 0 {
                next.push(q);
            }
        }
        ber_rev.push(rem as u8);
        digits = next;
    }
    for j in (0..ber_rev.len()).rev() {
        let b = ber_rev[j] | if j > 0 { 0x80 } else { 0 };
        out.push(b);
    }
}

#[cold]
#[inline(never)]
fn encode_ber_f64_large(f: f64, out: &mut Vec<u8>) {
    let bits = f.to_bits();
    let exp = (((bits >> 52) & 0x7FF) as i32) - 1023;
    let mant: u64 = (1u64 << 52) | (bits & 0x000F_FFFF_FFFF_FFFF);
    let shift = (exp - 52) as usize;
    let total_bits = (exp as usize) + 1;
    let n_chunks = total_bits.div_ceil(7);
    for chunk_idx in (0..n_chunks).rev() {
        let lo = chunk_idx * 7;
        let mut byte = 0u8;
        for b in 0..7 {
            let bit_pos = lo + b;
            if bit_pos >= shift && bit_pos - shift < 53 && ((mant >> (bit_pos - shift)) & 1) != 0 {
                byte |= 1u8 << b;
            }
        }
        if chunk_idx > 0 {
            byte |= 0x80;
        }
        out.push(byte);
    }
}

#[inline(never)]
fn pack_ber_value(vm: &mut Vm, raw_val: Value, out: &mut Vec<u8>) -> VmResult<()> {
    let mut val = raw_val;
    let mut val_owned = false;
    if !vm.overloads.is_empty() && vm.is_overloaded(val) {
        if let Some(res) = vm.call_unary_overload(val, "\"\"") {
            val = res?;
            val_owned = true;
        } else if let Some(res) = vm.call_unary_overload(val, "0+") {
            val = res?;
            val_owned = true;
        }
    }
    let res = pack_ber_value_inner(vm, val, out);
    if val_owned {
        vm.heap.release(val);
    }
    res
}

#[inline(never)]
fn pack_ber_value_inner(vm: &Vm, val: Value, out: &mut Vec<u8>) -> VmResult<()> {
    if let Some(iv) = val.as_exact_i128(&vm.heap) {
        if iv < 0 {
            return Err(vm.err_at("Cannot compress negative numbers in pack"));
        }
        encode_ber(iv as u128, out);
        return Ok(());
    }
    let f = val.to_f64(&vm.heap);
    if !f.is_finite() {
        let label = if f.is_nan() {
            "NaN"
        } else if f.is_sign_negative() {
            "-Inf"
        } else {
            "Inf"
        };
        return Err(vm.err_at_cur_parts("Cannot compress ", label, " in pack"));
    }
    if f < 0.0 {
        return Err(vm.err_at("Cannot compress negative numbers in pack"));
    }
    // Check if value is a string (unwrapping ScalarCell)
    let mut cur = val;
    while let Some(id) = cur.as_heap() {
        if let Some(HeapObj::ScalarCell(inner)) = vm.heap.get(id) {
            cur = *inner;
        } else {
            break;
        }
    }
    let str_opt: Option<String> = if let Some((b, l)) = cur.as_small_str() {
        Some(String::from_utf8_lossy(&b[..l]).into_owned())
    } else if let Some(id) = cur.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::Str(s)) => Some(s.clone()),
            _ => None,
        }
    } else {
        None
    };
    if let Some(s) = str_opt {
        let trimmed = s.trim_matches(|c: char| {
            matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c')
        });
        let digits_part = trimmed.strip_prefix('+').unwrap_or(trimmed);
        if !digits_part.is_empty() && digits_part.bytes().all(|b| b.is_ascii_digit()) {
            encode_ber_decimal_str(digits_part, out);
            return Ok(());
        }
        if f >= 18446744073709551616.0 {
            return Err(vm.err_at("Can only compress unsigned integers in pack"));
        }
        encode_ber(f.trunc() as u128, out);
        return Ok(());
    }
    if f < 18446744073709551616.0 {
        encode_ber(f.trunc() as u128, out);
    } else {
        encode_ber_f64_large(f, out);
    }
    Ok(())
}

#[inline(never)]
fn unpack_ber_value(vm: &mut Vm, bytes: &[u8], pos: &mut usize) -> VmResult<Option<Value>> {
    if *pos >= bytes.len() {
        return Ok(None);
    }
    let start = *pos;
    let mut terminated = false;
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        if (b & 0x80) == 0 {
            terminated = true;
            break;
        }
    }
    if !terminated {
        *pos = start;
        return Err(vm.err_at("Unterminated compressed integer in unpack"));
    }
    let ber = &bytes[start..*pos];
    let mut acc: u64 = 0;
    let mut fits_u64 = true;
    for &b in ber {
        if acc > (u64::MAX >> 7) {
            fits_u64 = false;
            break;
        }
        acc = (acc << 7) | ((b & 0x7F) as u64);
    }
    if fits_u64 {
        return Ok(Some(Value::from_i128(acc as i128, &mut vm.heap)));
    }
    let mut dec: Vec<u8> = vec![0];
    for &b in ber {
        let mut carry: u32 = (b & 0x7F) as u32;
        for d in dec.iter_mut() {
            let v = (*d as u32) * 128 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            dec.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    let s: String = dec.iter().rev().map(|&d| (b'0' + d) as char).collect();
    Ok(Some(vm.heap.alloc_str(s)))
}

#[inline(never)]
fn pack_resolve_str_arg(vm: &mut Vm, v: Value) -> VmResult<(String, bool)> {
    if !vm.overloads.is_empty() && vm.is_overloaded(v) {
        if let Some(res) = vm.call_unary_overload(v, "\"\"") {
            let rv = res?;
            let is_u = crate::stdlib::is_utf8_flagged(vm, rv);
            let s = rv.to_perl_string(&vm.heap, &vm.interner).into_owned();
            vm.heap.release(rv);
            return Ok((s, is_u));
        }
    }
    let is_u = crate::stdlib::is_utf8_flagged(vm, v);
    let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
    Ok((s, is_u))
}

#[inline(never)]
fn pack_template_starts_with_u(chars: &[char]) -> bool {
    let mut k = 0usize;
    pack_skip_ws_comments(chars, &mut k);
    while k < chars.len() && chars[k] == '(' {
        k += 1;
        pack_skip_ws_comments(chars, &mut k);
    }
    k < chars.len() && chars[k] == 'U'
}

#[cold]
#[inline(never)]
fn is_pack_arg_temporary(vm: &Vm, pack_arg_idx: usize) -> bool {
    use crate::bytecode::Op;
    let Some(frame) = vm.frames.last() else {
        return false;
    };
    let Some(sub) = vm.subs.get(frame.func_id as usize) else {
        return false;
    };
    let call_ip = frame.ip.saturating_sub(1).min(sub.ops.len());
    let scan_start = call_ip.saturating_sub(48);
    let mut clear_ip = scan_start;
    for k in (scan_start..call_ip).rev() {
        if matches!(sub.ops[k], Op::ClearList) {
            clear_ip = k + 1;
            break;
        }
    }
    let mut push_count = 0usize;
    let mut target_push_ip = None;
    let mut src_reg = None;
    for k in clear_ip..call_ip {
        match sub.ops[k] {
            Op::ArrayToList { .. }
            | Op::CallNamed { .. }
            | Op::CallValue { .. }
            | Op::CallMethod { .. }
            | Op::CallMethodDyn { .. } => {
                return true;
            }
            Op::PushList { src } => {
                if push_count == pack_arg_idx {
                    target_push_ip = Some(k);
                    src_reg = Some(src);
                    break;
                }
                push_count += 1;
            }
            Op::PushListFlatten { .. } => {
                if push_count == pack_arg_idx {
                    return true;
                }
                return false;
            }
            _ => {}
        }
    }
    let Some(push_ip) = target_push_ip else {
        return false;
    };
    let Some(reg) = src_reg else {
        return false;
    };
    let back_start = push_ip.saturating_sub(8);
    for k in (back_start..push_ip).rev() {
        match sub.ops[k] {
            Op::CallNamed { dst, .. }
            | Op::CallValue { dst, .. }
            | Op::CallMethod { dst, .. }
            | Op::CallMethodDyn { dst, .. }
            | Op::CallBuiltin { dst, .. }
            | Op::Concat { dst, .. }
            | Op::Add { dst, .. }
            | Op::Sub { dst, .. }
            | Op::Mul { dst, .. }
            | Op::Div { dst, .. }
            | Op::LoadConst { dst, .. }
            | Op::LoadStr { dst, .. }
            | Op::LoadVStr { dst, .. }
                if dst == reg =>
            {
                return true;
            }
            Op::LoadGlobal { dst, .. }
            | Op::LoadCell { dst, .. }
            | Op::LoadUpval { dst, .. }
            | Op::IndexGet { dst, .. }
            | Op::Move { dst, .. }
                if dst == reg =>
            {
                return false;
            }
            _ => {}
        }
    }
    false
}

#[cold]
#[inline(never)]
fn push_u0_raw_bytes_to_chars(bytes: &[u8], out_chars: &mut String) {
    let mut k = 0usize;
    while k < bytes.len() {
        match std::str::from_utf8(&bytes[k..]) {
            Ok(valid) => {
                out_chars.push_str(valid);
                break;
            }
            Err(e) => {
                let valid_len = e.valid_up_to();
                if valid_len > 0 {
                    let valid = unsafe { std::str::from_utf8_unchecked(&bytes[k..k + valid_len]) };
                    out_chars.push_str(valid);
                    k += valid_len;
                }
                let bad_len = e.error_len().unwrap_or(bytes.len() - k).max(1);
                for &b in &bytes[k..k + bad_len] {
                    out_chars.push_str(EXT_UTF8_PREFIX);
                    use std::fmt::Write as _;
                    let _ = write!(out_chars, "ff000000000000{:02x}", b);
                    out_chars.push(EXT_UTF8_SUFFIX);
                }
                k += bad_len;
            }
        }
    }
}

#[inline(never)]
fn perl_pack_str(vm: &mut Vm, tmpl: &str, args: &[Value]) -> VmResult<(String, bool)> {
    let chars: Vec<char> = tmpl.chars().collect();
    let mut out_bytes = Vec::new();
    let mut out_chars = String::new();
    let mut is_utf8 = false;
    let starts_u = pack_template_starts_with_u(&chars);
    let mut u0_mode = false;
    let mut c0_mode = !starts_u;
    let mut explicit_c0 = false;
    let mut warned_comma = false;
    let mut ai = 0usize;
    let mut group_bases = vec![0usize];
    let mut empty_group_iters = 0usize;
    perl_pack_slice(
        vm,
        &chars,
        args,
        &mut ai,
        &mut out_bytes,
        &mut out_chars,
        &mut is_utf8,
        &mut u0_mode,
        &mut c0_mode,
        &mut explicit_c0,
        &mut warned_comma,
        &mut group_bases,
        PackEndian::Native,
        0,
        &mut empty_group_iters,
    )?;
    if is_utf8 {
        Ok((out_chars, true))
    } else {
        Ok((raw_bytes_to_perl_str(&out_bytes), false))
    }
}

#[inline(never)]
fn promote_bytes_to_utf8_chars(out_bytes: &mut Vec<u8>, out_chars: &mut String, is_utf8: &mut bool) {
    if !*is_utf8 {
        for &b in out_bytes.iter() {
            out_chars.push(b as char);
        }
        out_bytes.clear();
        *is_utf8 = true;
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn perl_pack_slice(
    vm: &mut Vm,
    chars: &[char],
    args: &[Value],
    ai: &mut usize,
    out_bytes: &mut Vec<u8>,
    out_chars: &mut String,
    is_utf8: &mut bool,
    u0_mode: &mut bool,
    c0_mode: &mut bool,
    explicit_c0: &mut bool,
    warned_comma: &mut bool,
    group_bases: &mut Vec<usize>,
    group_endian: PackEndian,
    depth: usize,
    empty_group_iters: &mut usize,
) -> VmResult<()> {
    const MAX_EMPTY_GROUP_ITERS: usize = 100_000;
    let max_depth = vm.budget.max_depth.min(64);
    if depth > max_depth {
        return Err(vm.err_at("Too deeply nested ()-groups"));
    }
    let mut i = 0usize;
    while i < chars.len() {
        vm.charge_mctx_steps(1)?;
        let ch = chars[i];
        i += 1;
        if ch.is_ascii_whitespace() {
            continue;
        }
        if ch == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == ',' {
            if !*warned_comma {
                *warned_comma = true;
                emit_pack_warning(vm, "Invalid type ',' in pack");
            }
            continue;
        }
        if ch == '/' {
            return Err(vm.err_at("Invalid type '/' in pack"));
        }
        if ch == '(' {
            let close = find_matching_paren(chars, i);
            let sub = &chars[i..close];
            check_group_not_starting_with_count(vm, sub)?;
            i = (close + 1).min(chars.len());
            let (sub_endian, _) =
                parse_pack_mods_checked(vm, "pack", '(', chars, &mut i, group_endian)?;
            let (star, count) = parse_pack_count(vm, chars, &mut i)?;
            let saved_u0 = *u0_mode;
            let saved_c0 = *c0_mode;
            let saved_explicit_c0 = *explicit_c0;
            if star {
                while *ai < args.len() {
                    vm.charge_mctx_steps(1)?;
                    let prev_ai = *ai;
                    let sub_base = if *is_utf8 { out_chars.chars().count() } else { out_bytes.len() };
                    group_bases.push(sub_base);
                    let res = perl_pack_slice(
                        vm, sub, args, ai, out_bytes, out_chars, is_utf8, u0_mode, c0_mode,
                        explicit_c0, warned_comma, group_bases, sub_endian, depth + 1,
                        empty_group_iters,
                    );
                    group_bases.pop();
                    res?;
                    if *ai == prev_ai {
                        break;
                    }
                }
            } else {
                for iter_idx in 0..count {
                    vm.charge_mctx_steps(1)?;
                    let cur_out_len = if *is_utf8 { out_chars.len() } else { out_bytes.len() };
                    vm.check_str_budget(cur_out_len)?;
                    vm.check_heap_budget_add(cur_out_len)?;
                    let sub_base = if *is_utf8 { out_chars.chars().count() } else { out_bytes.len() };
                    let prev_ai = *ai;
                    group_bases.push(sub_base);
                    let res = perl_pack_slice(
                        vm, sub, args, ai, out_bytes, out_chars, is_utf8, u0_mode, c0_mode,
                        explicit_c0, warned_comma, group_bases, sub_endian, depth + 1,
                        empty_group_iters,
                    );
                    group_bases.pop();
                    res?;
                    let new_out_len = if *is_utf8 { out_chars.len() } else { out_bytes.len() };
                    if new_out_len == cur_out_len && (*ai == prev_ai || prev_ai >= args.len()) {
                        *empty_group_iters = empty_group_iters.saturating_add(1);
                        if *empty_group_iters > MAX_EMPTY_GROUP_ITERS {
                            return Err("Out of memory during pack\n".to_owned());
                        }
                    }
                    if new_out_len > cur_out_len {
                        let growth = new_out_len - cur_out_len;
                        let rem = count - iter_idx - 1;
                        if let Some(proj) = rem.checked_mul(growth).and_then(|g| new_out_len.checked_add(g)) {
                            vm.check_str_budget(proj)?;
                            vm.check_heap_budget_add(proj)?;
                        } else {
                            return Err("Out of memory during pack\n".to_owned());
                        }
                    }
                }
            }
            *u0_mode = saved_u0;
            *c0_mode = saved_c0;
            *explicit_c0 = saved_explicit_c0;
            continue;
        }
        if !matches!(
            ch,
            'a' | 'A' | 'Z' | 'b' | 'B' | 'h' | 'H' | 'c' | 'C' | 'W' | 's' | 'S' | 'l' | 'L'
                | 'i' | 'I' | 'n' | 'N' | 'v' | 'V' | 'q' | 'Q' | 'j' | 'J' | 'f' | 'F' | 'd'
                | 'D' | 'p' | 'P' | 'u' | 'U' | 'w' | 'x' | 'X' | '@' | '.'
        ) {
            return Err(vm.err_at(&format!("Invalid type '{}' in pack", ch)));
        }

        let (endian, is_bang) =
            parse_pack_mods_checked(vm, "pack", ch, chars, &mut i, group_endian)?;
        let (star, count, has_count) = parse_pack_count_with_flag(vm, chars, &mut i)?;

        // Check for counted prefix `TYPE/ITEM` (allowing optional whitespace before `/`)
        let mut slash_pos = i;
        pack_skip_ws_comments(chars, &mut slash_pos);
        if slash_pos < chars.len() && chars[slash_pos] == '/' {
            i = slash_pos + 1;
            pack_skip_ws_comments(chars, &mut i);
            if i >= chars.len() {
                return Err(vm.err_at("Code missing after '/' in pack"));
            }
            if matches!(chars[i], '*' | '[' | '0'..='9') {
                return Err(vm.err_at("'/' does not take a repeat count in pack"));
            }
            let item_start = i;
            let item_ch = chars[i];
            i += 1;
            let (item_endian, item_bang) =
                parse_pack_mods_checked(vm, "pack", item_ch, chars, &mut i, group_endian)?;
            let (item_star, item_count, item_has_count) = parse_pack_count_with_flag(vm, chars, &mut i)?;
            let is_string_item = matches!(item_ch, 'a' | 'A' | 'Z' | 'H' | 'h' | 'B' | 'b' | 'u');
            let mut item_bytes = Vec::new();
            let mut item_chars = String::new();
            let mut item_utf8 = false;
            let mut item_u0 = *u0_mode;
            let mut item_c0 = *c0_mode;
            let mut item_explicit_c0 = *explicit_c0;
            let mut item_bases = vec![0usize];
            let pfx_len: usize;
            if is_string_item {
                let item_slice = &chars[item_start..i];
                let mut synth: Vec<char> = Vec::new();
                let slice_to_run: &[char] = if !item_has_count && matches!(item_ch, 'a' | 'A' | 'Z') {
                    synth.push(item_ch);
                    synth.push('*');
                    &synth
                } else {
                    item_slice
                };
                perl_pack_slice(
                    vm,
                    slice_to_run,
                    args,
                    ai,
                    &mut item_bytes,
                    &mut item_chars,
                    &mut item_utf8,
                    &mut item_u0,
                    &mut item_c0,
                    &mut item_explicit_c0,
                    warned_comma,
                    &mut item_bases,
                    group_endian,
                    depth + 1,
                    empty_group_iters,
                )?;
                pfx_len = if item_utf8 {
                    item_chars.chars().count()
                } else {
                    item_bytes.len()
                };
            } else {
                let n_items = if !item_has_count || item_star {
                    args.len().saturating_sub(*ai)
                } else {
                    item_count.min(args.len().saturating_sub(*ai))
                };
                pfx_len = n_items;
                if n_items > 0 {
                    let mut synth = vec![item_ch];
                    if pack_type_allows_endian(item_ch) {
                        match item_endian {
                            PackEndian::Big => synth.push('>'),
                            PackEndian::Little => synth.push('<'),
                            PackEndian::Native => {}
                        }
                    }
                    if item_bang {
                        synth.push('!');
                    }
                    for dc in n_items.to_string().chars() {
                        synth.push(dc);
                    }
                    perl_pack_slice(
                        vm,
                        &synth,
                        args,
                        ai,
                        &mut item_bytes,
                        &mut item_chars,
                        &mut item_utf8,
                        &mut item_u0,
                        &mut item_c0,
                        &mut item_explicit_c0,
                        warned_comma,
                        &mut item_bases,
                        PackEndian::Native,
                        depth + 1,
                        empty_group_iters,
                    )?;
                }
            }
            let _ = (star, count, has_count);
            let mut pfx = Vec::new();
            pack_int_for_len(ch, endian, pfx_len, &mut pfx);
            let cur_len = if *is_utf8 { out_chars.len() } else { out_bytes.len() };
            let item_len = if item_utf8 {
                item_chars.len()
            } else {
                item_bytes.len()
            };
            let add_len = pfx.len().saturating_add(item_len);
            let total_len = cur_len.saturating_add(add_len);
            vm.check_str_budget(total_len)?;
            vm.check_heap_budget_add(total_len)?;
            if *is_utf8 || item_utf8 {
                promote_bytes_to_utf8_chars(out_bytes, out_chars, is_utf8);
                let utf8_add = pfx
                    .iter()
                    .map(|&b| (b as char).len_utf8())
                    .sum::<usize>()
                    .saturating_add(if item_utf8 {
                        item_chars.len()
                    } else {
                        item_bytes
                            .iter()
                            .map(|&b| (b as char).len_utf8())
                            .sum::<usize>()
                    });
                let utf8_total = out_chars.len().saturating_add(utf8_add);
                vm.check_str_budget(utf8_total)?;
                vm.check_heap_budget_add(utf8_total)?;
                out_chars
                    .try_reserve(utf8_add)
                    .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                for b in pfx {
                    out_chars.push(b as char);
                }
                if item_utf8 {
                    out_chars.push_str(&item_chars);
                } else {
                    for b in item_bytes {
                        out_chars.push(b as char);
                    }
                }
            } else {
                out_bytes
                    .try_reserve(add_len)
                    .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                out_bytes.extend_from_slice(&pfx);
                out_bytes.extend_from_slice(&item_bytes);
            }
            continue;
        }

        if ch == 'C' && !star && count == 0 {
            *u0_mode = false;
            *c0_mode = true;
            *explicit_c0 = true;
            continue;
        }
        if ch == 'U' && !star && count == 0 {
            *u0_mode = true;
            *c0_mode = false;
            *explicit_c0 = false;
            continue;
        }

        if ch == 'U' || ch == 'W' {
            if ch == 'U' && *c0_mode {
                let limit = if star { args.len().saturating_sub(*ai) } else { count };
                vm.charge_mctx_steps(limit.max(1))?;
                let cur_len = if *is_utf8 { out_chars.len() } else { out_bytes.len() };
                vm.check_str_budget(cur_len.saturating_add(limit))?;
                vm.check_heap_budget_add(cur_len.saturating_add(limit))?;
                for _ in 0..limit {
                    let cp = pack_arg_i128(vm, ch, args, ai)?.max(0) as u64;
                    if *is_utf8 {
                        let mut tmp = Vec::new();
                        encode_perl_ext_utf8(cp, &mut tmp);
                        vm.check_str_budget(out_chars.len().saturating_add(tmp.len()))?;
                        for b in tmp {
                            out_chars.push(b as char);
                        }
                    } else {
                        encode_perl_ext_utf8(cp, out_bytes);
                        vm.check_str_budget(out_bytes.len())?;
                    }
                }
                continue;
            }
            promote_bytes_to_utf8_chars(out_bytes, out_chars, is_utf8);
            let limit = if star { args.len().saturating_sub(*ai) } else { count };
            vm.charge_mctx_steps(limit.max(1))?;
            vm.check_str_budget(out_chars.len().saturating_add(limit))?;
            vm.check_heap_budget_add(out_chars.len().saturating_add(limit))?;
            for _ in 0..limit {
                let cp = pack_arg_i128(vm, ch, args, ai)?.max(0) as u64;
                if cp <= 0x10FFFF && !(0xD800..=0xDFFF).contains(&cp) {
                    out_chars.push(char::from_u32(cp as u32).unwrap_or('\u{FFFD}'));
                } else {
                    out_chars.push_str(EXT_UTF8_PREFIX);
                    use std::fmt::Write as _;
                    let _ = write!(out_chars, "{:x}", cp);
                    out_chars.push(EXT_UTF8_SUFFIX);
                }
                vm.check_str_budget(out_chars.len())?;
            }
            continue;
        }

        if matches!(ch, 'a' | 'A' | 'Z') {
            let v = args.get(*ai).copied().unwrap_or(Value::UNDEF);
            *ai += 1;
            let (s, flagged_u) = pack_resolve_str_arg(vm, v)?;
            let v_utf8 = flagged_u || s.chars().any(|c| (c as u32) > 0xFF);
            if v_utf8 && !*explicit_c0 && !*u0_mode {
                promote_bytes_to_utf8_chars(out_bytes, out_chars, is_utf8);
            }
            if *u0_mode {
                promote_bytes_to_utf8_chars(out_bytes, out_chars, is_utf8);
                let bs = perl_str_to_raw_bytes(&s, false);
                let n = if star {
                    bs.len() + if ch == 'Z' { 1 } else { 0 }
                } else {
                    count
                };
                let proj = out_chars
                    .len()
                    .checked_add(n)
                    .ok_or_else(|| "Out of memory during pack\n".to_owned())?;
                vm.check_str_budget(proj)?;
                vm.check_heap_budget_add(proj)?;
                vm.charge_mctx_steps(n.div_ceil(32).max(1))?;
                let max_copy = if ch == 'Z' && !star && n > 0 { n - 1 } else { n };
                let take = bs.len().min(max_copy);
                let pad = if ch == 'A' { b' ' } else { 0u8 };
                let mut tmp = Vec::new();
                tmp.try_reserve(n)
                    .map_err(|_| "Out of memory during pack\n".to_owned())?;
                tmp.extend_from_slice(&bs[..take]);
                tmp.resize(n, pad);
                push_u0_raw_bytes_to_chars(&tmp, out_chars);
            } else if *is_utf8 {
                let sc: Vec<char> = s.chars().collect();
                let n = if star {
                    sc.len() + if ch == 'Z' { 1 } else { 0 }
                } else {
                    count
                };
                let proj = out_chars
                    .len()
                    .checked_add(n)
                    .ok_or_else(|| "Out of memory during pack\n".to_owned())?;
                vm.check_str_budget(proj)?;
                vm.check_heap_budget_add(proj)?;
                vm.charge_mctx_steps(n.div_ceil(32).max(1))?;
                out_chars
                    .try_reserve(n)
                    .map_err(|_| "Out of memory during pack\n".to_owned())?;
                let max_copy = if ch == 'Z' && !star && n > 0 { n - 1 } else { n };
                let take = sc.len().min(max_copy);
                for &c in &sc[..take] {
                    out_chars.push(c);
                }
                let pad = if ch == 'A' { ' ' } else { '\0' };
                for _ in take..n {
                    out_chars.push(pad);
                }
            } else {
                let bs = perl_str_to_raw_bytes(&s, false);
                let n = if star {
                    bs.len() + if ch == 'Z' { 1 } else { 0 }
                } else {
                    count
                };
                let proj = out_bytes
                    .len()
                    .checked_add(n)
                    .ok_or_else(|| "Out of memory during pack\n".to_owned())?;
                vm.check_str_budget(proj)?;
                vm.check_heap_budget_add(proj)?;
                vm.charge_mctx_steps(n.div_ceil(32).max(1))?;
                out_bytes
                    .try_reserve(n)
                    .map_err(|_| "Out of memory during pack\n".to_owned())?;
                let max_copy = if ch == 'Z' && !star && n > 0 { n - 1 } else { n };
                let take = bs.len().min(max_copy);
                out_bytes.extend_from_slice(&bs[..take]);
                let pad = if ch == 'A' { b' ' } else { 0u8 };
                out_bytes.resize(out_bytes.len() + (n - take), pad);
            }
            continue;
        }

        if ch == '.' {
            let delta = pack_arg_i128(vm, ch, args, ai)?;
            let cur_units = if *is_utf8 {
                if is_bang {
                    out_chars.len()
                } else {
                    out_chars.chars().count()
                }
            } else {
                out_bytes.len()
            };
            let base_char = if star {
                0
            } else if count == 0 {
                if *is_utf8 { out_chars.chars().count() } else { out_bytes.len() }
            } else {
                let idx = group_bases.len().saturating_sub(count);
                group_bases[idx]
            };
            let base_units = if *is_utf8 && is_bang {
                utf8_char_prefix_byte_len(out_chars, base_char)
            } else {
                base_char
            };
            let target_signed = (base_units as i128) + delta;
            if target_signed < 0 {
                return Err(vm.err_at("'.' outside of string in pack"));
            }
            let target_u = usize::try_from(target_signed)
                .map_err(|_| "Out of memory during pack\n".to_owned())?;
            if *is_utf8 {
                if is_bang {
                    if target_u < cur_units {
                        let mut new_b = target_u;
                        while new_b > 0 && !out_chars.is_char_boundary(new_b) {
                            new_b -= 1;
                        }
                        out_chars.truncate(new_b);
                        let new_c = out_chars.chars().count();
                        for b in group_bases.iter_mut() {
                            if *b > new_c { *b = new_c; }
                        }
                    } else {
                        let add = target_u - cur_units;
                        let proj = out_chars
                            .len()
                            .checked_add(add)
                            .ok_or_else(|| "Out of memory during pack\n".to_owned())?;
                        vm.check_str_budget(proj)?;
                        vm.check_heap_budget_add(proj)?;
                        vm.charge_mctx_steps(add.div_ceil(32).max(1))?;
                        out_chars
                            .try_reserve(add)
                            .map_err(|_| "Out of memory during pack\n".to_owned())?;
                        for _ in 0..add {
                            out_chars.push('\0');
                        }
                    }
                } else if target_u < cur_units {
                    let bi = utf8_char_prefix_byte_len(out_chars, target_u);
                    out_chars.truncate(bi);
                    for b in group_bases.iter_mut() {
                        if *b > target_u { *b = target_u; }
                    }
                } else {
                    let add = target_u - cur_units;
                    let proj = out_chars
                        .len()
                        .checked_add(add)
                        .ok_or_else(|| "Out of memory during pack\n".to_owned())?;
                    vm.check_str_budget(proj)?;
                    out_chars
                        .try_reserve(add)
                        .map_err(|_| "Out of memory during pack\n".to_owned())?;
                    for _ in 0..add {
                        out_chars.push('\0');
                    }
                }
            } else if target_u < cur_units {
                out_bytes.truncate(target_u);
                for b in group_bases.iter_mut() {
                    if *b > target_u { *b = target_u; }
                }
            } else {
                let add = target_u - cur_units;
                vm.check_str_budget(target_u)?;
                vm.check_heap_budget_add(target_u)?;
                vm.charge_mctx_steps(add.div_ceil(32).max(1))?;
                out_bytes
                    .try_reserve(add)
                    .map_err(|_| "Out of memory during pack\n".to_owned())?;
                out_bytes.resize(target_u, 0);
            }
            continue;
        }

        let cur_out_len = if *is_utf8 || *u0_mode { out_chars.len() } else { out_bytes.len() };
        let est_add: Option<usize> = match ch {
            'C' | 'c' | 'w' => Some(if star { args.len().saturating_sub(*ai) } else { count }),
            'n' | 'v' | 's' | 'S' => {
                let lim = if star { args.len().saturating_sub(*ai) } else { count };
                lim.checked_mul(2)
            }
            'N' | 'V' | 'f' => {
                let lim = if star { args.len().saturating_sub(*ai) } else { count };
                lim.checked_mul(4)
            }
            'l' | 'L' | 'i' | 'I' => {
                let lim = if star { args.len().saturating_sub(*ai) } else { count };
                let w = if is_bang && matches!(ch, 'l' | 'L') {
                    std::mem::size_of::<std::os::raw::c_long>()
                } else {
                    4
                };
                lim.checked_mul(w)
            }
            'q' | 'Q' | 'j' | 'J' | 'd' | 'F' | 'D' => {
                let lim = if star { args.len().saturating_sub(*ai) } else { count };
                lim.checked_mul(8)
            }
            'H' | 'h' => {
                if star { Some(0) } else { Some(count.div_ceil(2)) }
            }
            'B' | 'b' => {
                if star { Some(0) } else { Some(count.div_ceil(8)) }
            }
            'p' | 'P' => {
                let lim = if ch == 'P' {
                    1
                } else if star {
                    args.len().saturating_sub(*ai)
                } else {
                    count
                };
                lim.checked_mul(std::mem::size_of::<usize>())
            }
            _ => Some(0),
        };
        let est_add = est_add.ok_or_else(|| "Out of memory during pack\n".to_owned())?;
        let est_total = cur_out_len
            .checked_add(est_add)
            .ok_or_else(|| "Out of memory during pack\n".to_owned())?;
        vm.check_str_budget(est_total)?;
        vm.check_heap_budget_add(est_total)?;
        if est_add > 0 {
            vm.charge_mctx_steps(est_add.div_ceil(32).max(1))?;
        }

        let mut tmp_bytes = Vec::new();
        let target: &mut Vec<u8> = if *is_utf8 || *u0_mode { &mut tmp_bytes } else { out_bytes };
        if est_add > 0 {
            target
                .try_reserve(est_add)
                .map_err(|_| "Out of memory during pack\n".to_owned())?;
        }

        match ch {
            'C' | 'c' => {
                let limit = if star { args.len().saturating_sub(*ai) } else { count };
                for _ in 0..limit {
                    let v = pack_arg_i128(vm, ch, args, ai)?;
                    target.push(v as u8);
                }
            }
            'n' => {
                let limit = if star { args.len().saturating_sub(*ai) } else { count };
                for _ in 0..limit {
                    let v = pack_arg_i128(vm, ch, args, ai)? as u16;
                    target.extend_from_slice(&v.to_be_bytes());
                }
            }
            'N' => {
                let limit = if star { args.len().saturating_sub(*ai) } else { count };
                for _ in 0..limit {
                    let v = pack_arg_i128(vm, ch, args, ai)? as u32;
                    target.extend_from_slice(&v.to_be_bytes());
                }
            }
            'v' => {
                let limit = if star { args.len().saturating_sub(*ai) } else { count };
                for _ in 0..limit {
                    let v = pack_arg_i128(vm, ch, args, ai)? as u16;
                    target.extend_from_slice(&v.to_le_bytes());
                }
            }
            'V' => {
                let limit = if star { args.len().saturating_sub(*ai) } else { count };
                for _ in 0..limit {
                    let v = pack_arg_i128(vm, ch, args, ai)? as u32;
                    target.extend_from_slice(&v.to_le_bytes());
                }
            }
            's' | 'S' => {
                let limit = if star { args.len().saturating_sub(*ai) } else { count };
                for _ in 0..limit {
                    let v = pack_arg_i128(vm, ch, args, ai)? as u16;
                    match endian {
                        PackEndian::Big => target.extend_from_slice(&v.to_be_bytes()),
                        PackEndian::Little => target.extend_from_slice(&v.to_le_bytes()),
                        PackEndian::Native => target.extend_from_slice(&v.to_ne_bytes()),
                    }
                }
            }
            'l' | 'L' | 'i' | 'I' => {
                let limit = if star { args.len().saturating_sub(*ai) } else { count };
                let use_native_long = is_bang && matches!(ch, 'l' | 'L') && std::mem::size_of::<std::os::raw::c_long>() == 8;
                for _ in 0..limit {
                    if use_native_long {
                        let v = pack_arg_i128(vm, ch, args, ai)? as u64;
                        match endian {
                            PackEndian::Big => target.extend_from_slice(&v.to_be_bytes()),
                            PackEndian::Little => target.extend_from_slice(&v.to_le_bytes()),
                            PackEndian::Native => target.extend_from_slice(&v.to_ne_bytes()),
                        }
                    } else {
                        let v = pack_arg_i128(vm, ch, args, ai)? as u32;
                        match endian {
                            PackEndian::Big => target.extend_from_slice(&v.to_be_bytes()),
                            PackEndian::Little => target.extend_from_slice(&v.to_le_bytes()),
                            PackEndian::Native => target.extend_from_slice(&v.to_ne_bytes()),
                        }
                    }
                }
            }
            'q' | 'Q' | 'j' | 'J' => {
                let limit = if star { args.len().saturating_sub(*ai) } else { count };
                for _ in 0..limit {
                    let v = pack_arg_i128(vm, ch, args, ai)? as u64;
                    match endian {
                        PackEndian::Big => target.extend_from_slice(&v.to_be_bytes()),
                        PackEndian::Little => target.extend_from_slice(&v.to_le_bytes()),
                        PackEndian::Native => target.extend_from_slice(&v.to_ne_bytes()),
                    }
                }
            }
            'f' => {
                let limit = if star { args.len().saturating_sub(*ai) } else { count };
                for _ in 0..limit {
                    let v = args.get(*ai).map(|x| x.to_f64(&vm.heap) as f32).unwrap_or(0.0);
                    *ai += 1;
                    match endian {
                        PackEndian::Big => target.extend_from_slice(&v.to_be_bytes()),
                        PackEndian::Little => target.extend_from_slice(&v.to_le_bytes()),
                        PackEndian::Native => target.extend_from_slice(&v.to_ne_bytes()),
                    }
                }
            }
            'd' | 'F' | 'D' => {
                let limit = if star { args.len().saturating_sub(*ai) } else { count };
                for _ in 0..limit {
                    let v = args.get(*ai).map(|x| x.to_f64(&vm.heap)).unwrap_or(0.0);
                    *ai += 1;
                    match endian {
                        PackEndian::Big => target.extend_from_slice(&v.to_be_bytes()),
                        PackEndian::Little => target.extend_from_slice(&v.to_le_bytes()),
                        PackEndian::Native => target.extend_from_slice(&v.to_ne_bytes()),
                    }
                }
            }
            'w' => {
                let limit = if star { args.len().saturating_sub(*ai) } else { count };
                for _ in 0..limit {
                    let val = args.get(*ai).copied().unwrap_or(Value::ZERO);
                    *ai += 1;
                    pack_ber_value(vm, val, target)?;
                }
            }
            'H' | 'h' => {
                let s = if let Some(&v) = args.get(*ai) {
                    pack_resolve_str_arg(vm, v)?.0
                } else {
                    String::new()
                };
                *ai += 1;
                let nibs: Vec<u8> = s
                    .bytes()
                    .filter_map(|b| (b as char).to_digit(16).map(|d| d as u8))
                    .collect();
                let n = if star { nibs.len() } else { count };
                let needed = n.div_ceil(2);
                let new_len = target
                    .len()
                    .checked_add(needed)
                    .ok_or_else(|| "Out of memory during string extend\n".to_owned())?;
                vm.check_str_budget(new_len)?;
                target
                    .try_reserve(needed)
                    .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                let mut k = 0usize;
                while k < n {
                    let a = nibs.get(k).copied().unwrap_or(0);
                    let b = if k + 1 < n {
                        nibs.get(k + 1).copied().unwrap_or(0)
                    } else {
                        0
                    };
                    if ch == 'H' {
                        target.push((a << 4) | b);
                    } else {
                        target.push((b << 4) | a);
                    }
                    k += 2;
                }
            }
            'B' | 'b' => {
                let s = if let Some(&v) = args.get(*ai) {
                    pack_resolve_str_arg(vm, v)?.0
                } else {
                    String::new()
                };
                *ai += 1;
                let bits: Vec<u8> = s.bytes().map(|b| b & 1).collect();
                let n = if star { bits.len() } else { count };
                let needed = n.div_ceil(8);
                let new_len = target
                    .len()
                    .checked_add(needed)
                    .ok_or_else(|| "Out of memory during string extend\n".to_owned())?;
                vm.check_str_budget(new_len)?;
                target
                    .try_reserve(needed)
                    .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                let mut k = 0usize;
                while k < n {
                    let mut byte = 0u8;
                    for j in 0..8 {
                        if k + j >= n {
                            break;
                        }
                        let bit = bits.get(k + j).copied().unwrap_or(0);
                        if ch == 'B' {
                            byte |= bit << (7 - j);
                        } else {
                            byte |= bit << j;
                        }
                    }
                    target.push(byte);
                    k += 8;
                }
            }
            'u' => {
                let v = args.get(*ai).copied().unwrap_or(Value::UNDEF);
                *ai += 1;
                let (s, _) = pack_resolve_str_arg(vm, v)?;
                let bs = perl_str_to_raw_bytes(&s, false);
                if has_count && !star && count > 63 {
                    emit_pack_warning(vm, "Field too wide in 'u' format in pack");
                }
                let line_len = if !has_count || star { 45 } else { count };
                let chunk_size = if line_len < 3 {
                    45
                } else {
                    (line_len / 3).min(21) * 3
                };
                let lines = bs.len().div_ceil(chunk_size);
                let needed = lines
                    .saturating_mul(2)
                    .saturating_add(bs.len().div_ceil(3).saturating_mul(4));
                let new_len = target
                    .len()
                    .checked_add(needed)
                    .ok_or_else(|| "Out of memory during string extend\n".to_owned())?;
                vm.check_str_budget(new_len)?;
                target
                    .try_reserve(needed)
                    .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                uuencode_bytes(&bs, line_len, target);
            }
            'p' | 'P' => {
                let limit = if ch == 'P' {
                    1
                } else if star {
                    args.len().saturating_sub(*ai)
                } else {
                    count
                };
                for _ in 0..limit {
                    let arg_pos = *ai;
                    let v = args.get(arg_pos).copied().unwrap_or(Value::UNDEF);
                    *ai += 1;
                    let handle: usize = if !v.is_defined(&vm.heap) {
                        0
                    } else {
                        if is_pack_arg_temporary(vm, arg_pos + 1) {
                            emit_pack_warning(vm, "Attempt to pack pointer to temporary value");
                        }
                        let (s, _) = pack_resolve_str_arg(vm, v)?;
                        let bs = perl_str_to_raw_bytes(&s, false);
                        if let Some(pos) = vm.pack_ptr_table.iter().position(|e| e == &bs) {
                            pos + 1
                        } else {
                            let add = bs.capacity().saturating_add(std::mem::size_of::<Vec<u8>>());
                            vm.check_heap_budget_add(add)?;
                            vm.pack_ptr_table_bytes = vm.pack_ptr_table_bytes.saturating_add(add);
                            vm.pack_ptr_table.push(bs);
                            vm.pack_ptr_table.len()
                        }
                    };
                    target.extend_from_slice(&handle.to_ne_bytes());
                }
            }
            'x' => {
                let pad = if is_bang {
                    let cur_len = if *is_utf8 { out_chars.chars().count() } else { target.len() };
                    if count > 1 {
                        let rem = cur_len % count;
                        if rem != 0 { count - rem } else { 0 }
                    } else {
                        0
                    }
                } else {
                    count
                };
                if pad > 0 {
                    let new_len = target.len().saturating_add(pad);
                    vm.check_str_budget(new_len)?;
                    vm.check_heap_budget_add(new_len)?;
                    vm.charge_mctx_steps(pad.div_ceil(32).max(1))?;
                    target
                        .try_reserve(pad)
                        .map_err(|_| "Out of memory during pack\n".to_owned())?;
                    target.resize(new_len, 0);
                }
            }
            'X' => {
                let cur_len = if *is_utf8 { out_chars.chars().count() } else { target.len() };
                let backup = if is_bang {
                    if count > 1 { cur_len % count } else { 0 }
                } else {
                    count
                };
                let new_len = cur_len.saturating_sub(backup);
                if !*is_utf8 {
                    target.truncate(new_len);
                } else {
                    for _ in 0..backup {
                        out_chars.pop();
                    }
                }
                for b in group_bases.iter_mut() {
                    if *b > new_len {
                        *b = new_len;
                    }
                }
            }
            '@' => {
                let gbase = *group_bases.last().unwrap_or(&0);
                if !*is_utf8 {
                    let abs_target = gbase.saturating_add(count);
                    if abs_target > target.len() {
                        vm.check_str_budget(abs_target)?;
                        vm.check_heap_budget_add(abs_target)?;
                        let add = abs_target - target.len();
                        vm.charge_mctx_steps(add.div_ceil(32).max(1))?;
                        target
                            .try_reserve(add)
                            .map_err(|_| "Out of memory during pack\n".to_owned())?;
                        target.resize(abs_target, 0);
                    } else {
                        target.truncate(abs_target);
                    }
                } else if is_bang {
                    let base_b = utf8_char_prefix_byte_len(out_chars, gbase);
                    let target_b = base_b.saturating_add(count);
                    let cur_b = out_chars.len();
                    if target_b > cur_b {
                        vm.check_str_budget(target_b)?;
                        vm.check_heap_budget_add(target_b)?;
                        let add = target_b - cur_b;
                        vm.charge_mctx_steps(add.div_ceil(32).max(1))?;
                        out_chars
                            .try_reserve(add)
                            .map_err(|_| "Out of memory during pack\n".to_owned())?;
                        for _ in 0..add {
                            out_chars.push('\0');
                        }
                    } else {
                        let mut nb = target_b;
                        while nb > 0 && !out_chars.is_char_boundary(nb) {
                            nb -= 1;
                        }
                        out_chars.truncate(nb);
                    }
                } else {
                    let cur_c = out_chars.chars().count();
                    let abs_target = gbase.saturating_add(count);
                    if abs_target > cur_c {
                        let add = abs_target - cur_c;
                        let proj = out_chars.len().saturating_add(add);
                        vm.check_str_budget(proj)?;
                        vm.check_heap_budget_add(proj)?;
                        vm.charge_mctx_steps(add.div_ceil(32).max(1))?;
                        out_chars
                            .try_reserve(add)
                            .map_err(|_| "Out of memory during pack\n".to_owned())?;
                        for _ in 0..add {
                            out_chars.push('\0');
                        }
                    } else {
                        let bi = utf8_char_prefix_byte_len(out_chars, abs_target);
                        out_chars.truncate(bi);
                    }
                }
            }
            _ => {}
        }
        if !tmp_bytes.is_empty() {
            if *u0_mode {
                if std::str::from_utf8(&tmp_bytes).is_err() {
                    let mut p = 0usize;
                    while p < tmp_bytes.len() {
                        let _ = decode_one_perl_utf8(vm, &tmp_bytes, &mut p);
                    }
                }
                promote_bytes_to_utf8_chars(out_bytes, out_chars, is_utf8);
                push_u0_raw_bytes_to_chars(&tmp_bytes, out_chars);
            } else if *is_utf8 {
                for b in tmp_bytes {
                    out_chars.push(b as char);
                }
            }
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn decode_one_perl_utf8(vm: &mut Vm, bytes: &[u8], pos: &mut usize) -> Option<u64> {
    if *pos >= bytes.len() {
        return None;
    }
    let start = *pos;
    let b0 = bytes[start];
    if b0 < 0x80 {
        *pos += 1;
        return Some(b0 as u64);
    }
    let warn_malformed = |vm: &mut Vm, detail: String| {
        let msg = vm.err_at_cur_parts("Malformed UTF-8 character: ", &detail, "");
        let _ = vm.emit_runtime_warning(msg);
    };
    if b0 < 0xC0 {
        *pos += 1;
        warn_malformed(
            vm,
            format!(
                "\\x{:02x} (unexpected continuation byte 0x{:02x}, with no preceding start byte)",
                b0, b0
            ),
        );
        return Some(0xFFFD);
    }
    // Determine expected sequence length (Perl extended UTF-8 supports up to 7 bytes for 0xFE, 13 for 0xFF)
    let (expected_len, init_cp, min_cp): (usize, u64, u64) = if b0 < 0xE0 {
        (2, (b0 & 0x1F) as u64, 0x80)
    } else if b0 < 0xF0 {
        (3, (b0 & 0x0F) as u64, 0x800)
    } else if b0 < 0xF8 {
        (4, (b0 & 0x07) as u64, 0x10000)
    } else if b0 < 0xFC {
        (5, (b0 & 0x03) as u64, 0x200000)
    } else if b0 < 0xFE {
        (6, (b0 & 0x01) as u64, 0x4000000)
    } else if b0 == 0xFE {
        (7, 0, 0x80000000)
    } else {
        // 0xFF (Perl 13-byte extended UTF-8)
        (13, 0, 0x10_0000_0000)
    };
    let avail = bytes.len() - start;
    let mut cp = init_cp;
    let mut consumed = 1usize;
    let mut non_cont_at: Option<usize> = None;
    let check_len = expected_len.min(avail);
    for k in 1..check_len {
        let bk = bytes[start + k];
        if (bk & 0xC0) != 0x80 {
            non_cont_at = Some(k);
            break;
        }
        cp = (cp << 6) | ((bk & 0x3F) as u64);
        consumed += 1;
    }
    *pos += consumed;
    let is_short = avail < expected_len;
    if is_short || non_cont_at.is_some() {
        let shown_end = (start + expected_len).min(bytes.len());
        let bad_hex: String = bytes[start..shown_end]
            .iter()
            .map(|b| format!("\\x{:02x}", b))
            .collect();
        if is_short {
            warn_malformed(
                vm,
                format!(
                    "{} (too short; {} byte{} available, need {})",
                    bad_hex,
                    avail,
                    if avail == 1 { "" } else { "s" },
                    expected_len
                ),
            );
        }
        if let Some(k) = non_cont_at {
            let pos_desc = if k == 1 {
                "immediately".to_owned()
            } else {
                format!("{} bytes", k)
            };
            warn_malformed(
                vm,
                format!(
                    "{} (unexpected non-continuation byte 0x{:02x}, {} after start byte 0x{:02x}; need {} bytes, got {})",
                    bad_hex, bytes[start + k], pos_desc, b0, expected_len, k
                ),
            );
        }
        let rem_bits = (expected_len - consumed) * 6;
        if rem_bits < 64 {
            let max_cp = (cp << rem_bits) | ((1u64 << rem_bits) - 1);
            if max_cp < min_cp {
                let pfx_hex: String = bytes[start..start + consumed]
                    .iter()
                    .map(|b| format!("\\x{:02x}", b))
                    .collect();
                warn_malformed(
                    vm,
                    format!(
                        "{} (any UTF-8 sequence that starts with \"{}\" is overlong which can and should be represented with a different, shorter sequence)",
                        bad_hex, pfx_hex
                    ),
                );
            }
        }
        return Some(0xFFFD);
    }
    if cp < min_cp {
        let bad_hex: String = bytes[start..start + expected_len]
            .iter()
            .map(|b| format!("\\x{:02x}", b))
            .collect();
        warn_malformed(
            vm,
            format!(
                "{} (overlong; instead use shorter sequence to represent U+{:04X})",
                bad_hex, cp
            ),
        );
        return Some(0xFFFD);
    }
    // Check UTF-8 warnings for surrogates / nonchars / non-Unicode (>0x10FFFF)
    let wmask = vm.caller_warnings_mask(0);
    let utf8_warn = (wmask & crate::bytecode::warn_flags::UTF8_OFF) == 0
        && ((wmask & crate::bytecode::warn_flags::UTF8) != 0
            || vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap));
    if utf8_warn {
        if (0xD800..=0xDFFF).contains(&cp) {
            let msg = format!(
                "UTF-16 surrogate U+{:04X} at {} line {}.\n",
                cp,
                vm.current_file(),
                vm.current_line()
            );
            let _ = vm.emit_runtime_warning(msg);
        } else if cp > 0x10FFFF {
            let msg = format!(
                "Code point 0x{:X} is not Unicode, may not be portable at {} line {}.\n",
                cp,
                vm.current_file(),
                vm.current_line()
            );
            let _ = vm.emit_runtime_warning(msg);
        } else if (0xFDD0..=0xFDEF).contains(&cp) || (cp & 0xFFFE) == 0xFFFE {
            let msg = format!(
                "Unicode non-character U+{:04X} is not recommended for open interchange at {} line {}.\n",
                cp,
                vm.current_file(),
                vm.current_line()
            );
            let _ = vm.emit_runtime_warning(msg);
        }
    }
    Some(cp)
}

#[inline(never)]
fn perl_unpack_str(vm: &mut Vm, tmpl: &str, data: &str, data_is_utf8: bool) -> VmResult<Vec<Value>> {
    let chars: Vec<char> = tmpl.chars().collect();
    let byte_only_ascii = data.is_ascii()
        && tmpl
            .bytes()
            .all(|b| matches!(b, b'H' | b'h' | b'B' | b'b' | b'*' | b'0'..=b'9' | b' ' | b'\t' | b'\n'));
    let data_chars_owned: Vec<char> = if byte_only_ascii {
        Vec::new()
    } else {
        data.chars().collect()
    };
    let char_bytes_owned: Vec<u8> = if byte_only_ascii {
        Vec::new()
    } else {
        data_chars_owned.iter().map(|&c| (c as u32) as u8).collect()
    };
    let char_bytes: &[u8] = if byte_only_ascii {
        data.as_bytes()
    } else {
        &char_bytes_owned
    };
    let ext_utf8 = if !byte_only_ascii && data.contains(EXT_UTF8_PREFIX) {
        Some(decode_extended_utf8_sentinels(data))
    } else {
        None
    };
    let utf8_bytes = ext_utf8.as_deref().unwrap_or_else(|| data.as_bytes());
    let mut out = Vec::new();
    let mut pos = 0usize;
    let starts_u = pack_template_starts_with_u(&chars);
    let mut u0_mode = is_cur_bytes_mode(vm)
        && (data_is_utf8 || (!byte_only_ascii && data.chars().any(|c| (c as u32) > 0xFF)));
    let mut c0_mode = !u0_mode && !starts_u;
    let mut explicit_c0 = false;
    let mut warned_comma = false;
    let mut group_bases = vec![0usize];
    let mut empty_group_iters = 0usize;
    if let Err(err) = perl_unpack_slice(
        vm,
        &chars,
        char_bytes,
        utf8_bytes,
        &data_chars_owned,
        data_is_utf8,
        &mut pos,
        &mut u0_mode,
        &mut c0_mode,
        &mut explicit_c0,
        &mut warned_comma,
        &mut out,
        &mut group_bases,
        PackEndian::Native,
        0,
        &mut empty_group_iters,
    ) {
        for v in out {
            vm.heap.release(v);
        }
        return Err(err);
    }
    Ok(out)
}

#[inline(never)]
fn unpack_one_int(
    bytes: &[u8],
    pos: &mut usize,
    ch: char,
    endian: PackEndian,
    is_bang: bool,
) -> Option<i128> {
    match ch {
        'C' => {
            if *pos >= bytes.len() { return None; }
            let v = bytes[*pos] as i128;
            *pos += 1;
            Some(v)
        }
        'c' => {
            if *pos >= bytes.len() { return None; }
            let v = (bytes[*pos] as i8) as i128;
            *pos += 1;
            Some(v)
        }
        'n' => {
            if *pos + 2 > bytes.len() { return None; }
            let b = [bytes[*pos], bytes[*pos + 1]];
            let v = if is_bang {
                i16::from_be_bytes(b) as i128
            } else {
                u16::from_be_bytes(b) as i128
            };
            *pos += 2;
            Some(v)
        }
        'v' => {
            if *pos + 2 > bytes.len() { return None; }
            let b = [bytes[*pos], bytes[*pos + 1]];
            let v = if is_bang {
                i16::from_le_bytes(b) as i128
            } else {
                u16::from_le_bytes(b) as i128
            };
            *pos += 2;
            Some(v)
        }
        'N' => {
            if *pos + 4 > bytes.len() { return None; }
            let b = [bytes[*pos], bytes[*pos + 1], bytes[*pos + 2], bytes[*pos + 3]];
            let v = if is_bang {
                i32::from_be_bytes(b) as i128
            } else {
                u32::from_be_bytes(b) as i128
            };
            *pos += 4;
            Some(v)
        }
        'V' => {
            if *pos + 4 > bytes.len() { return None; }
            let b = [bytes[*pos], bytes[*pos + 1], bytes[*pos + 2], bytes[*pos + 3]];
            let v = if is_bang {
                i32::from_le_bytes(b) as i128
            } else {
                u32::from_le_bytes(b) as i128
            };
            *pos += 4;
            Some(v)
        }
        's' => {
            if *pos + 2 > bytes.len() { return None; }
            let b = [bytes[*pos], bytes[*pos + 1]];
            let v = match endian {
                PackEndian::Big => i16::from_be_bytes(b),
                PackEndian::Little => i16::from_le_bytes(b),
                PackEndian::Native => i16::from_ne_bytes(b),
            } as i128;
            *pos += 2;
            Some(v)
        }
        'S' => {
            if *pos + 2 > bytes.len() { return None; }
            let b = [bytes[*pos], bytes[*pos + 1]];
            let v = match endian {
                PackEndian::Big => u16::from_be_bytes(b),
                PackEndian::Little => u16::from_le_bytes(b),
                PackEndian::Native => u16::from_ne_bytes(b),
            } as i128;
            *pos += 2;
            Some(v)
        }
        'l' | 'i' => {
            if *pos + 4 > bytes.len() { return None; }
            let b = [bytes[*pos], bytes[*pos + 1], bytes[*pos + 2], bytes[*pos + 3]];
            let v = match endian {
                PackEndian::Big => i32::from_be_bytes(b),
                PackEndian::Little => i32::from_le_bytes(b),
                PackEndian::Native => i32::from_ne_bytes(b),
            } as i128;
            *pos += 4;
            Some(v)
        }
        'L' | 'I' => {
            if *pos + 4 > bytes.len() { return None; }
            let b = [bytes[*pos], bytes[*pos + 1], bytes[*pos + 2], bytes[*pos + 3]];
            let v = match endian {
                PackEndian::Big => u32::from_be_bytes(b),
                PackEndian::Little => u32::from_le_bytes(b),
                PackEndian::Native => u32::from_ne_bytes(b),
            } as i128;
            *pos += 4;
            Some(v)
        }
        'q' | 'j' => {
            if *pos + 8 > bytes.len() { return None; }
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[*pos..*pos + 8]);
            let v = match endian {
                PackEndian::Big => i64::from_be_bytes(b),
                PackEndian::Little => i64::from_le_bytes(b),
                PackEndian::Native => i64::from_ne_bytes(b),
            } as i128;
            *pos += 8;
            Some(v)
        }
        'Q' | 'J' => {
            if *pos + 8 > bytes.len() { return None; }
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[*pos..*pos + 8]);
            let v = match endian {
                PackEndian::Big => u64::from_be_bytes(b),
                PackEndian::Little => u64::from_le_bytes(b),
                PackEndian::Native => u64::from_ne_bytes(b),
            } as i128;
            *pos += 8;
            Some(v)
        }
        'w' => {
            if *pos >= bytes.len() { return None; }
            let mut acc: u128 = 0;
            let start = *pos;
            while *pos < bytes.len() {
                let b = bytes[*pos];
                *pos += 1;
                acc = (acc << 7) | ((b & 0x7F) as u128);
                if (b & 0x80) == 0 {
                    return Some(acc as i128);
                }
            }
            *pos = start;
            None
        }
        _ => None,
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn perl_unpack_slice(
    vm: &mut Vm, chars: &[char], raw_bytes: &[u8], utf8_bytes: &[u8],
    data_chars: &[char], data_is_utf8: bool, pos: &mut usize,
    u0_mode: &mut bool, c0_mode: &mut bool, explicit_c0: &mut bool,
    warned_comma: &mut bool, out: &mut Vec<Value>,
    group_bases: &mut Vec<usize>, group_endian: PackEndian, depth: usize,
    empty_group_iters: &mut usize,
) -> VmResult<()> {
    const MAX_EMPTY_GROUP_ITERS: usize = 100_000;
    let max_depth = vm.budget.max_depth.min(64);
    if depth > max_depth {
        return Err(vm.err_at("Too deeply nested ()-groups"));
    }
    let mut i = 0usize;
    while i < chars.len() {
        vm.charge_mctx_steps(1)?;
        let ch = chars[i];
        i += 1;
        if ch.is_ascii_whitespace() {
            continue;
        }
        if ch == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == ',' {
            if !*warned_comma {
                *warned_comma = true;
                emit_pack_warning(vm, "Invalid type ',' in unpack");
            }
            continue;
        }
        if ch == '/' {
            return Err(vm.err_at("'/' must follow a numeric type in unpack"));
        }

        let bytes: &[u8] = if *u0_mode { utf8_bytes } else { raw_bytes };

        // Checksum `%N`
        if ch == '%' {
            let start_d = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let csum_bits: u32 = if i > start_d {
                chars[start_d..i].iter().collect::<String>().parse().unwrap_or(16)
            } else {
                16
            };
            pack_skip_ws_comments(chars, &mut i);
            if i < chars.len() {
                let sub_start = i;
                let lead_ch = chars[i];
                if lead_ch == '(' {
                    let close = find_matching_paren(chars, i + 1);
                    i = (close + 1).min(chars.len());
                    let _ = parse_pack_mods(chars, &mut i);
                    let _ = parse_pack_count(vm, chars, &mut i)?;
                } else {
                    i += 1;
                    let _ = parse_pack_mods(chars, &mut i);
                    let _ = parse_pack_count(vm, chars, &mut i)?;
                    let mut sp = i;
                    pack_skip_ws_comments(chars, &mut sp);
                    if sp < chars.len() && chars[sp] == '/' {
                        i = sp + 1;
                        pack_skip_ws_comments(chars, &mut i);
                        if i < chars.len() {
                            i += 1;
                            let _ = parse_pack_mods(chars, &mut i);
                            let _ = parse_pack_count(vm, chars, &mut i)?;
                        }
                    }
                }
                let mut sub_out = Vec::new();
                if let Err(err) = perl_unpack_slice(
                    vm,
                    &chars[sub_start..i],
                    raw_bytes,
                    utf8_bytes,
                    data_chars,
                    data_is_utf8,
                    pos,
                    u0_mode,
                    c0_mode,
                    explicit_c0,
                    warned_comma,
                    &mut sub_out,
                    group_bases,
                    group_endian,
                    depth + 1,
                    empty_group_iters,
                ) {
                    for v in sub_out {
                        vm.heap.release(v);
                    }
                    return Err(err);
                }
                let new_len = out.len().saturating_add(1);
                if let Err(err) = vm.charge_mctx_steps(sub_out.len().max(1)).and_then(|()| {
                    vm.check_arr_and_heap_budget(
                        new_len,
                        new_len.saturating_mul(std::mem::size_of::<Value>()).saturating_add(64),
                    )
                }) {
                    for v in sub_out {
                        vm.heap.release(v);
                    }
                    return Err(err);
                }
                if lead_ch == 'u' {
                    for v in sub_out {
                        vm.heap.release(v);
                    }
                    out.push(Value::ZERO);
                } else if matches!(lead_ch, 'B' | 'b') {
                    let mut bits_sum: u128 = 0;
                    for v in sub_out {
                        let s = v.to_perl_string(&vm.heap, &vm.interner);
                        bits_sum += s.bytes().filter(|&b| b == b'1').count() as u128;
                        vm.heap.release(v);
                    }
                    let masked = if csum_bits == 0 || csum_bits >= 64 {
                        bits_sum as u64 as i128
                    } else {
                        (bits_sum & ((1u128 << csum_bits) - 1)) as i128
                    };
                    out.push(Value::from_i128(masked, &mut vm.heap));
                } else if matches!(lead_ch, 'a' | 'A' | 'Z') {
                    let mut byte_sum: u128 = 0;
                    for v in sub_out {
                        let s = v.to_perl_string(&vm.heap, &vm.interner);
                        for c in s.chars() {
                            byte_sum = byte_sum.wrapping_add(c as u128);
                        }
                        vm.heap.release(v);
                    }
                    let masked = if csum_bits == 0 || csum_bits >= 64 {
                        byte_sum as u64 as i128
                    } else {
                        (byte_sum & ((1u128 << csum_bits) - 1)) as i128
                    };
                    out.push(Value::from_i128(masked, &mut vm.heap));
                } else if matches!(lead_ch, 'f' | 'F' | 'd' | 'D') {
                    let mut fsum = 0.0_f64;
                    for v in sub_out {
                        fsum += v.to_f64(&vm.heap);
                        vm.heap.release(v);
                    }
                    if csum_bits > 0 && csum_bits <= 1023 {
                        let m = 2.0_f64.powi(csum_bits as i32);
                        fsum -= (fsum / m).floor() * m;
                        if fsum >= m || fsum < 0.0 {
                            fsum = 0.0;
                        }
                    }
                    out.push(Value::from_f64(fsum));
                } else if csum_bits > 64 {
                    let mut fsum = 0.0_f64;
                    for v in sub_out {
                        fsum += v.to_f64(&vm.heap);
                        vm.heap.release(v);
                    }
                    if csum_bits <= 1023 {
                        let m = 2.0_f64.powi(csum_bits as i32);
                        fsum -= (fsum / m).floor() * m;
                        if fsum >= m || fsum < 0.0 {
                            fsum = 0.0;
                        }
                    } else if fsum < 0.0 {
                        fsum = 0.0;
                    }
                    out.push(vm.num_to_value(fsum));
                } else {
                    let mut sum: u128 = 0;
                    for v in sub_out {
                        let n = v.as_exact_i128(&vm.heap).unwrap_or_else(|| v.to_i64(&vm.heap) as i128);
                        sum = sum.wrapping_add(n as u128);
                        vm.heap.release(v);
                    }
                    let masked = if csum_bits == 0 || csum_bits == 64 {
                        sum as u64 as i128
                    } else {
                        (sum & ((1u128 << csum_bits) - 1)) as i128
                    };
                    out.push(Value::from_i128(masked, &mut vm.heap));
                }
            }
            continue;
        }

        if ch == '(' {
            let close = find_matching_paren(chars, i);
            let sub = &chars[i..close];
            check_group_not_starting_with_count(vm, sub)?;
            i = (close + 1).min(chars.len());
            let (sub_endian, _) =
                parse_pack_mods_checked(vm, "unpack", '(', chars, &mut i, group_endian)?;
            let (star, count) = parse_pack_count(vm, chars, &mut i)?;
            let saved_u0 = *u0_mode;
            let saved_c0 = *c0_mode;
            let saved_explicit_c0 = *explicit_c0;
            if star {
                while *pos < bytes.len() {
                    vm.charge_mctx_steps(1)?;
                    let prev_pos = *pos;
                    group_bases.push(prev_pos);
                    let res = perl_unpack_slice(
                        vm, sub, raw_bytes, utf8_bytes, data_chars, data_is_utf8, pos, u0_mode,
                        c0_mode, explicit_c0, warned_comma, out, group_bases, sub_endian, depth + 1,
                        empty_group_iters,
                    );
                    group_bases.pop();
                    res?;
                    if *pos <= prev_pos {
                        break;
                    }
                }
            } else {
                for _ in 0..count {
                    vm.charge_mctx_steps(1)?;
                    let sub_base = *pos;
                    let prev_out_len = out.len();
                    group_bases.push(sub_base);
                    let res = perl_unpack_slice(
                        vm, sub, raw_bytes, utf8_bytes, data_chars, data_is_utf8, pos, u0_mode,
                        c0_mode, explicit_c0, warned_comma, out, group_bases, sub_endian, depth + 1,
                        empty_group_iters,
                    );
                    group_bases.pop();
                    res?;
                    if *pos == sub_base && out.len() == prev_out_len {
                        *empty_group_iters = empty_group_iters.saturating_add(1);
                        if *empty_group_iters > MAX_EMPTY_GROUP_ITERS {
                            return Err("Out of memory during unpack\n".to_owned());
                        }
                    }
                }
            }
            if *u0_mode != saved_u0 {
                if saved_u0 {
                    *pos = data_chars[..(*pos).min(data_chars.len())]
                        .iter()
                        .map(|c| c.len_utf8())
                        .sum();
                } else {
                    *pos = utf8_byte_to_char_idx(data_chars, 0, *pos);
                }
            }
            *u0_mode = saved_u0;
            *c0_mode = saved_c0;
            *explicit_c0 = saved_explicit_c0;
            continue;
        }
        if !matches!(
            ch,
            'a' | 'A' | 'Z' | 'b' | 'B' | 'h' | 'H' | 'c' | 'C' | 'W' | 's' | 'S' | 'l' | 'L'
                | 'i' | 'I' | 'n' | 'N' | 'v' | 'V' | 'q' | 'Q' | 'j' | 'J' | 'f' | 'F' | 'd'
                | 'D' | 'p' | 'P' | 'u' | 'U' | 'w' | 'x' | 'X' | '@' | '.'
        ) {
            return Err(vm.err_at(&format!("Invalid type '{}' in unpack", ch)));
        }

        let (endian, is_bang) =
            parse_pack_mods_checked(vm, "unpack", ch, chars, &mut i, group_endian)?;
        let (star, count) = parse_pack_count(vm, chars, &mut i)?;

        // Counted prefix `TYPE/ITEM` (supports whitespace before `/`, `a3/A`, `Z*/A*`, `A/(SL)`, chained `a/a*/a*`)
        let mut slash_pos = i;
        pack_skip_ws_comments(chars, &mut slash_pos);
        if slash_pos < chars.len() && chars[slash_pos] == '/' {
            // Unpack the length prefix using `ch`
            let mut pfx_synth = vec![ch];
            if pack_type_allows_endian(ch) {
                match endian {
                    PackEndian::Big => pfx_synth.push('>'),
                    PackEndian::Little => pfx_synth.push('<'),
                    PackEndian::Native => {}
                }
            }
            if is_bang {
                pfx_synth.push('!');
            }
            if star {
                pfx_synth.push('*');
            } else {
                for dc in count.to_string().chars() {
                    pfx_synth.push(dc);
                }
            }
            let mut pfx_out = Vec::new();
            if let Err(err) = perl_unpack_slice(
                vm,
                &pfx_synth,
                raw_bytes,
                utf8_bytes,
                data_chars,
                data_is_utf8,
                pos,
                u0_mode,
                c0_mode,
                explicit_c0,
                warned_comma,
                &mut pfx_out,
                group_bases,
                PackEndian::Native,
                depth + 1,
                empty_group_iters,
            ) {
                for v in pfx_out {
                    vm.heap.release(v);
                }
                return Err(err);
            }
            let mut cur_len: Option<usize> = pfx_out.first().map(|v| {
                let n = v.to_i64(&vm.heap);
                n.max(0) as usize
            });
            for v in pfx_out {
                vm.heap.release(v);
            }
            i = slash_pos;
            while i < chars.len() && chars[i] == '/' {
                i += 1;
                pack_skip_ws_comments(chars, &mut i);
                if i >= chars.len() {
                    return Err(vm.err_at("Code missing after '/' in unpack"));
                }
                if matches!(chars[i], '*' | '[' | '0'..='9') {
                    return Err(vm.err_at("'/' does not take a repeat count in unpack"));
                }
                let Some(item_len) = cur_len else {
                    if *pos > 0 || depth > 0 {
                        return Err(vm.err_at("length/code after end of string in unpack"));
                    }
                    // Consume the item syntax and stop
                    if chars[i] == '(' {
                        let close = find_matching_paren(chars, i + 1);
                        i = (close + 1).min(chars.len());
                        let _ = parse_pack_mods(chars, &mut i);
                    } else {
                        i += 1;
                        let _ = parse_pack_mods(chars, &mut i);
                        let _ = parse_pack_count(vm, chars, &mut i)?;
                    }
                    break;
                };
                if chars[i] == '(' {
                    let close = find_matching_paren(chars, i + 1);
                    let sub = &chars[i + 1..close];
                    check_group_not_starting_with_count(vm, sub)?;
                    i = (close + 1).min(chars.len());
                    let (sub_endian, _) =
                        parse_pack_mods_checked(vm, "unpack", '(', chars, &mut i, group_endian)?;
                    let saved_u0 = *u0_mode;
                    let saved_c0 = *c0_mode;
                    let saved_explicit_c0 = *explicit_c0;
                    for _ in 0..item_len {
                        vm.charge_mctx_steps(1)?;
                        let sub_base = *pos;
                        let prev_out_len = out.len();
                        group_bases.push(sub_base);
                        let res = perl_unpack_slice(
                            vm, sub, raw_bytes, utf8_bytes, data_chars, data_is_utf8, pos, u0_mode,
                            c0_mode, explicit_c0, warned_comma, out, group_bases, sub_endian, depth + 1,
                            empty_group_iters,
                        );
                        group_bases.pop();
                        res?;
                        if *pos == sub_base && out.len() == prev_out_len {
                            *empty_group_iters = empty_group_iters.saturating_add(1);
                            if *empty_group_iters > MAX_EMPTY_GROUP_ITERS {
                                return Err("Out of memory during unpack\n".to_owned());
                            }
                        }
                    }
                    if *u0_mode != saved_u0 {
                        if saved_u0 {
                            *pos = data_chars[..(*pos).min(data_chars.len())]
                                .iter()
                                .map(|c| c.len_utf8())
                                .sum();
                        } else {
                            *pos = utf8_byte_to_char_idx(data_chars, 0, *pos);
                        }
                    }
                    *u0_mode = saved_u0;
                    *c0_mode = saved_c0;
                    *explicit_c0 = saved_explicit_c0;
                    break;
                }
                let item_ch = chars[i];
                i += 1;
                let (item_endian, item_bang) =
                    parse_pack_mods_checked(vm, "unpack", item_ch, chars, &mut i, group_endian)?;
                let (item_star, _item_count) = parse_pack_count(vm, chars, &mut i)?;
                let mut next_slash = i;
                pack_skip_ws_comments(chars, &mut next_slash);
                let has_chained_slash = next_slash < chars.len() && chars[next_slash] == '/';
                let cur_bytes = if *u0_mode { utf8_bytes } else { raw_bytes };
                if !has_chained_slash && item_star && matches!(item_ch, 'a' | 'A' | 'Z') && *pos + item_len > cur_bytes.len() {
                    return Err(vm.err_at("length/code after end of string in unpack"));
                }
                if !has_chained_slash && item_len == 0 && matches!(item_ch, 'C' | 'U') {
                    break;
                }
                let mut synth = vec![item_ch];
                if pack_type_allows_endian(item_ch) {
                    match item_endian {
                        PackEndian::Big => synth.push('>'),
                        PackEndian::Little => synth.push('<'),
                        PackEndian::Native => {}
                    }
                }
                if item_bang {
                    synth.push('!');
                }
                for dc in item_len.to_string().chars() {
                    synth.push(dc);
                }
                if has_chained_slash {
                    let mut tmp_out = Vec::new();
                    if let Err(err) = perl_unpack_slice(
                        vm,
                        &synth,
                        raw_bytes,
                        utf8_bytes,
                        data_chars,
                        data_is_utf8,
                        pos,
                        u0_mode,
                        c0_mode,
                        explicit_c0,
                        warned_comma,
                        &mut tmp_out,
                        group_bases,
                        PackEndian::Native,
                        depth + 1,
                        empty_group_iters,
                    ) {
                        for v in tmp_out {
                            vm.heap.release(v);
                        }
                        return Err(err);
                    }
                    cur_len = tmp_out.first().map(|v| v.to_i64(&vm.heap).max(0) as usize);
                    for v in tmp_out {
                        vm.heap.release(v);
                    }
                    i = next_slash;
                } else {
                    perl_unpack_slice(
                        vm,
                        &synth,
                        raw_bytes,
                        utf8_bytes,
                        data_chars,
                        data_is_utf8,
                        pos,
                        u0_mode,
                        c0_mode,
                        explicit_c0,
                        warned_comma,
                        out,
                        group_bases,
                        PackEndian::Native,
                        depth + 1,
                        empty_group_iters,
                    )?;
                    break;
                }
            }
            continue;
        }

        if ch == 'C' && !star && count == 0 {
            if *u0_mode {
                *pos = utf8_byte_to_char_idx(data_chars, 0, *pos);
            }
            *u0_mode = false;
            *c0_mode = true;
            *explicit_c0 = true;
            continue;
        }
        if ch == 'U' && !star && count == 0 {
            if !*u0_mode {
                *pos = data_chars[..(*pos).min(data_chars.len())]
                    .iter()
                    .map(|c| c.len_utf8())
                    .sum();
            }
            *u0_mode = true;
            *c0_mode = false;
            *explicit_c0 = false;
            continue;
        }

        match ch {
            '.' => {
                let new_len = out.len().saturating_add(1);
                vm.check_arr_and_heap_budget(
                    new_len,
                    new_len.saturating_mul(std::mem::size_of::<Value>()),
                )?;
                let off: i64 = if count == 0 && !star {
                    0
                } else {
                    let base = if star {
                        0
                    } else {
                        let idx = group_bases.len().saturating_sub(count);
                        group_bases[idx]
                    };
                    if is_bang && !*u0_mode {
                        let cur_b: usize = data_chars[..(*pos).min(data_chars.len())]
                            .iter()
                            .map(|c| c.len_utf8())
                            .sum();
                        let base_b: usize = data_chars[..base.min(data_chars.len())]
                            .iter()
                            .map(|c| c.len_utf8())
                            .sum();
                        (cur_b as i64) - (base_b as i64)
                    } else {
                        (*pos as i64) - (base as i64)
                    }
                };
                out.push(Value::from_i48_unchecked(off));
            }
            'a' | 'A' | 'Z' => {
                let n = if star {
                    bytes.len().saturating_sub(*pos)
                } else {
                    count.min(bytes.len().saturating_sub(*pos))
                };
                let new_len = out.len().saturating_add(1);
                vm.check_str_budget(n)?;
                vm.check_arr_and_heap_budget(
                    new_len,
                    new_len
                        .saturating_mul(std::mem::size_of::<Value>())
                        .saturating_add(n)
                        .saturating_add(64),
                )?;
                vm.charge_mctx_steps(n.div_ceil(32).max(1))?;
                if !*u0_mode && *pos <= data_chars.len() {
                    let slice_chars = &data_chars[*pos..(*pos + n).min(data_chars.len())];
                    if ch == 'Z' && star {
                        if let Some(z) = slice_chars.iter().position(|&c| c == '\0') {
                            let s: String = slice_chars[..z].iter().collect();
                            *pos += z + 1;
                            out.push(vm.heap.alloc_str(s));
                            continue;
                        }
                    }
                    *pos += slice_chars.len();
                    let mut s: String = slice_chars.iter().collect();
                    if ch == 'A' {
                        let uni_ws = data_is_utf8 && !*explicit_c0;
                        if uni_ws {
                            s = s.trim_end_matches(|c: char| c.is_whitespace() || c == '\0').to_owned();
                        } else {
                            s = s.trim_end_matches(|c| c == ' ' || c == '\0').to_owned();
                        }
                    } else if ch == 'Z' {
                        if let Some(z) = s.find('\0') {
                            s.truncate(z);
                        }
                    }
                    out.push(vm.heap.alloc_str(s));
                } else {
                    let slice = &bytes[*pos..*pos + n];
                    if ch == 'Z' && star {
                        if let Some(z) = slice.iter().position(|&b| b == 0) {
                            let s = raw_bytes_to_perl_str(&slice[..z]);
                            *pos += z + 1;
                            out.push(vm.heap.alloc_str(s));
                            continue;
                        }
                    }
                    *pos += n;
                    let mut s = raw_bytes_to_perl_str(slice);
                    if ch == 'A' {
                        s = s.trim_end_matches(|c| c == ' ' || c == '\0').to_owned();
                    } else if ch == 'Z' {
                        if let Some(z) = s.find('\0') {
                            s.truncate(z);
                        }
                    }
                    out.push(vm.heap.alloc_str(s));
                }
            }
            'C' | 'c' | 'n' | 'N' | 'v' | 'V' | 's' | 'S' | 'l' | 'L' | 'i' | 'I' | 'q' | 'Q' | 'j' | 'J' | 'w' => {
                let eff_ch = if is_bang && std::mem::size_of::<std::os::raw::c_long>() == 8 {
                    match ch {
                        'l' => 'q',
                        'L' => 'Q',
                        _ => ch,
                    }
                } else {
                    ch
                };
                let step = match eff_ch {
                    'C' | 'c' | 'w' => 1,
                    'n' | 'v' | 's' | 'S' => 2,
                    'N' | 'V' | 'l' | 'L' | 'i' | 'I' => 4,
                    'q' | 'Q' | 'j' | 'J' => 8,
                    _ => 1,
                };
                let avail = bytes.len().saturating_sub(*pos) / step;
                let limit = if star { avail } else { count.min(avail) };
                let target_len = out.len().saturating_add(limit);
                vm.charge_mctx_steps(limit.max(1))?;
                vm.check_arr_and_heap_budget(
                    target_len,
                    target_len.saturating_mul(std::mem::size_of::<Value>()),
                )?;
                out.try_reserve(limit)
                    .map_err(|_| "Out of memory during array extend\n".to_owned())?;
                for _ in 0..limit {
                    if eff_ch == 'w' {
                        match unpack_ber_value(vm, bytes, pos)? {
                            Some(v) => out.push(v),
                            None => break,
                        }
                    } else {
                        let Some(v) = unpack_one_int(bytes, pos, eff_ch, endian, is_bang) else {
                            break;
                        };
                        const I48_MIN: i128 = -(1i128 << 47);
                        const I48_MAX: i128 = (1i128 << 47) - 1;
                        if !(I48_MIN..=I48_MAX).contains(&v) {
                            vm.check_heap_budget_add(
                                out.capacity()
                                    .saturating_mul(std::mem::size_of::<Value>())
                                    .saturating_add(64),
                            )?;
                        }
                        out.push(Value::from_i128(v, &mut vm.heap));
                    }
                }
            }
            'f' => {
                let avail = bytes.len().saturating_sub(*pos) / 4;
                let limit = if star { avail } else { count.min(avail) };
                let target_len = out.len().saturating_add(limit);
                vm.charge_mctx_steps(limit.max(1))?;
                vm.check_arr_and_heap_budget(
                    target_len,
                    target_len.saturating_mul(std::mem::size_of::<Value>()),
                )?;
                out.try_reserve(limit)
                    .map_err(|_| "Out of memory during array extend\n".to_owned())?;
                for _ in 0..limit {
                    if *pos + 4 > bytes.len() { break; }
                    let b = [bytes[*pos], bytes[*pos + 1], bytes[*pos + 2], bytes[*pos + 3]];
                    *pos += 4;
                    let v = match endian {
                        PackEndian::Big => f32::from_be_bytes(b),
                        PackEndian::Little => f32::from_le_bytes(b),
                        PackEndian::Native => f32::from_ne_bytes(b),
                    };
                    out.push(Value::from_f64(v as f64));
                }
            }
            'd' | 'F' | 'D' => {
                let avail = bytes.len().saturating_sub(*pos) / 8;
                let limit = if star { avail } else { count.min(avail) };
                let target_len = out.len().saturating_add(limit);
                vm.charge_mctx_steps(limit.max(1))?;
                vm.check_arr_and_heap_budget(
                    target_len,
                    target_len.saturating_mul(std::mem::size_of::<Value>()),
                )?;
                out.try_reserve(limit)
                    .map_err(|_| "Out of memory during array extend\n".to_owned())?;
                for _ in 0..limit {
                    if *pos + 8 > bytes.len() { break; }
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&bytes[*pos..*pos + 8]);
                    *pos += 8;
                    let v = match endian {
                        PackEndian::Big => f64::from_be_bytes(b),
                        PackEndian::Little => f64::from_le_bytes(b),
                        PackEndian::Native => f64::from_ne_bytes(b),
                    };
                    out.push(Value::from_f64(v));
                }
            }
            'U' => {
                if *c0_mode {
                    let mut taken = 0usize;
                    while *pos < raw_bytes.len() && (star || taken < count) {
                        vm.charge_mctx_steps(1)?;
                        if let Some(cp) = decode_one_perl_utf8(vm, raw_bytes, pos) {
                            let nl = out.len().saturating_add(1);
                            vm.check_arr_and_heap_budget(
                                nl,
                                nl.saturating_mul(std::mem::size_of::<Value>()),
                            )?;
                            out.push(Value::from_i128(cp as i128, &mut vm.heap));
                            taken += 1;
                        } else {
                            break;
                        }
                    }
                } else if *u0_mode {
                    let mut taken = 0usize;
                    while *pos < utf8_bytes.len() && (star || taken < count) {
                        vm.charge_mctx_steps(1)?;
                        if let Some(cp) = decode_one_perl_utf8(vm, utf8_bytes, pos) {
                            let nl = out.len().saturating_add(1);
                            vm.check_arr_and_heap_budget(
                                nl,
                                nl.saturating_mul(std::mem::size_of::<Value>()),
                            )?;
                            out.push(Value::from_i128(cp as i128, &mut vm.heap));
                            taken += 1;
                        } else {
                            break;
                        }
                    }
                } else {
                    let mut taken = 0usize;
                    while *pos < data_chars.len() && (star || taken < count) {
                        vm.charge_mctx_steps(1)?;
                        let nl = out.len().saturating_add(1);
                        vm.check_arr_and_heap_budget(
                            nl,
                            nl.saturating_mul(std::mem::size_of::<Value>()),
                        )?;
                        if data_chars[*pos] == '\u{10FFFE}' {
                            if let Some(cp) = decode_ext_utf8_from_chars(data_chars, pos) {
                                out.push(Value::from_i128(cp as i128, &mut vm.heap));
                                taken += 1;
                                continue;
                            }
                        }
                        let c = data_chars[*pos];
                        *pos += 1;
                        out.push(Value::from_i48_unchecked(c as i64));
                        taken += 1;
                    }
                }
            }
            'W' => {
                if *u0_mode {
                    let mut taken = 0usize;
                    while *pos < utf8_bytes.len() && (star || taken < count) {
                        vm.charge_mctx_steps(1)?;
                        if let Some(cp) = decode_one_perl_utf8(vm, utf8_bytes, pos) {
                            let nl = out.len().saturating_add(1);
                            vm.check_arr_and_heap_budget(
                                nl,
                                nl.saturating_mul(std::mem::size_of::<Value>()),
                            )?;
                            out.push(Value::from_i128(cp as i128, &mut vm.heap));
                            taken += 1;
                        } else {
                            break;
                        }
                    }
                } else {
                    let mut taken = 0usize;
                    while *pos < data_chars.len() && (star || taken < count) {
                        vm.charge_mctx_steps(1)?;
                        let nl = out.len().saturating_add(1);
                        vm.check_arr_and_heap_budget(
                            nl,
                            nl.saturating_mul(std::mem::size_of::<Value>()),
                        )?;
                        if data_chars[*pos] == '\u{10FFFE}' {
                            if let Some(cp) = decode_ext_utf8_from_chars(data_chars, pos) {
                                out.push(Value::from_i128(cp as i128, &mut vm.heap));
                                taken += 1;
                                continue;
                            }
                        }
                        let c = data_chars[*pos];
                        *pos += 1;
                        out.push(Value::from_i48_unchecked(c as i64));
                        taken += 1;
                    }
                }
            }
            'u' => {
                let new_len = out.len().saturating_add(1);
                let vec_bytes = new_len.saturating_mul(std::mem::size_of::<Value>());
                vm.check_arr_and_heap_budget(new_len, vec_bytes)?;
                let max_u = vm.effective_str_budget().saturating_sub(vec_bytes);
                let decoded = uudecode_bytes(bytes, pos, max_u)?;
                vm.charge_mctx_steps(decoded.len().div_ceil(32).max(1))?;
                vm.check_str_budget(decoded.len())?;
                let s = raw_bytes_to_perl_str(&decoded);
                vm.check_str_budget(s.len())?;
                vm.check_arr_and_heap_budget(
                    new_len,
                    vec_bytes.saturating_add(s.len()).saturating_add(64),
                )?;
                out.push(vm.heap.alloc_str(s));
            }
            'H' | 'h' => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let avail_nibs = bytes.len().saturating_sub(*pos).saturating_mul(2);
                let n = if star { avail_nibs } else { count.min(avail_nibs) };
                let new_len = out.len().saturating_add(1);
                vm.check_str_budget(n)?;
                vm.check_arr_and_heap_budget(
                    new_len,
                    new_len
                        .saturating_mul(std::mem::size_of::<Value>())
                        .saturating_add(n)
                        .saturating_add(64),
                )?;
                vm.charge_mctx_steps(n.div_ceil(32).max(1))?;
                let mut hex = String::new();
                hex.try_reserve(n)
                    .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                while hex.len() < n && *pos < bytes.len() {
                    let b = bytes[*pos];
                    *pos += 1;
                    if ch == 'H' {
                        hex.push(HEX[(b >> 4) as usize] as char);
                        if hex.len() < n {
                            hex.push(HEX[(b & 0x0F) as usize] as char);
                        }
                    } else {
                        hex.push(HEX[(b & 0x0F) as usize] as char);
                        if hex.len() < n {
                            hex.push(HEX[(b >> 4) as usize] as char);
                        }
                    }
                }
                out.push(vm.heap.alloc_str(hex));
            }
            'B' | 'b' => {
                let avail_bits = bytes.len().saturating_sub(*pos).saturating_mul(8);
                let n = if star { avail_bits } else { count.min(avail_bits) };
                let new_len = out.len().saturating_add(1);
                vm.check_str_budget(n)?;
                vm.check_arr_and_heap_budget(
                    new_len,
                    new_len
                        .saturating_mul(std::mem::size_of::<Value>())
                        .saturating_add(n)
                        .saturating_add(64),
                )?;
                vm.charge_mctx_steps(n.div_ceil(32).max(1))?;
                let mut bits = String::new();
                bits.try_reserve(n)
                    .map_err(|_| "Out of memory during string extend\n".to_owned())?;
                while bits.len() < n && *pos < bytes.len() {
                    let byte = bytes[*pos];
                    *pos += 1;
                    for j in 0..8 {
                        if bits.len() >= n {
                            break;
                        }
                        let bit = if ch == 'B' {
                            (byte >> (7 - j)) & 1
                        } else {
                            (byte >> j) & 1
                        };
                        bits.push(if bit != 0 { '1' } else { '0' });
                    }
                }
                out.push(vm.heap.alloc_str(bits));
            }
            'p' => {
                let psz = std::mem::size_of::<usize>();
                let avail = bytes.len().saturating_sub(*pos) / psz;
                let limit = if star { avail } else { count.min(avail) };
                let target_len = out.len().saturating_add(limit);
                vm.charge_mctx_steps(limit.max(1))?;
                vm.check_arr_and_heap_budget(
                    target_len,
                    target_len.saturating_mul(std::mem::size_of::<Value>()),
                )?;
                out.try_reserve(limit)
                    .map_err(|_| "Out of memory during array extend\n".to_owned())?;
                for _ in 0..limit {
                    if *pos + psz > bytes.len() { break; }
                    let mut b = [0u8; std::mem::size_of::<usize>()];
                    b.copy_from_slice(&bytes[*pos..*pos + psz]);
                    *pos += psz;
                    let handle = usize::from_ne_bytes(b);
                    if handle == 0 {
                        out.push(Value::UNDEF);
                    } else {
                        let s_opt = vm.pack_ptr_table.get(handle - 1).map(|buf| {
                            let end = buf.iter().position(|&x| x == 0).unwrap_or(buf.len());
                            raw_bytes_to_perl_str(&buf[..end])
                        });
                        match s_opt {
                            Some(s) => {
                                vm.check_str_budget(s.len())?;
                                vm.check_heap_budget_add(
                                    out.capacity()
                                        .saturating_mul(std::mem::size_of::<Value>())
                                        .saturating_add(s.len())
                                        .saturating_add(64),
                                )?;
                                vm.charge_mctx_steps(s.len().div_ceil(32).max(1))?;
                                out.push(vm.heap.alloc_str(s));
                            }
                            None => out.push(Value::UNDEF),
                        }
                    }
                }
            }
            'P' => {
                if star {
                    return Err(vm.err_at("'P' must have an explicit size in unpack"));
                }
                let psz = std::mem::size_of::<usize>();
                if *pos + psz <= bytes.len() {
                    let new_len = out.len().saturating_add(1);
                    let vec_bytes = new_len.saturating_mul(std::mem::size_of::<Value>());
                    vm.check_arr_and_heap_budget(new_len, vec_bytes)?;
                    let mut b = [0u8; std::mem::size_of::<usize>()];
                    b.copy_from_slice(&bytes[*pos..*pos + psz]);
                    *pos += psz;
                    let handle = usize::from_ne_bytes(b);
                    if handle == 0 {
                        out.push(Value::UNDEF);
                    } else {
                        let s_opt = vm.pack_ptr_table.get(handle - 1).map(|buf| {
                            if count <= buf.len() {
                                raw_bytes_to_perl_str(&buf[..count])
                            } else {
                                let mut ext = Vec::with_capacity(buf.len() + 1);
                                ext.extend_from_slice(buf);
                                ext.push(0);
                                let take = count.min(ext.len());
                                raw_bytes_to_perl_str(&ext[..take])
                            }
                        });
                        match s_opt {
                            Some(s) => {
                                vm.check_str_budget(s.len())?;
                                vm.check_arr_and_heap_budget(
                                    new_len,
                                    vec_bytes.saturating_add(s.len()).saturating_add(64),
                                )?;
                                vm.charge_mctx_steps(s.len().div_ceil(32).max(1))?;
                                out.push(vm.heap.alloc_str(s));
                            }
                            None => out.push(Value::UNDEF),
                        }
                    }
                }
            }
            'x' => {
                if is_bang {
                    if count > 1 {
                        let rem = *pos % count;
                        if rem != 0 {
                            *pos = (*pos + count - rem).min(bytes.len());
                        }
                    }
                } else if star {
                    *pos = bytes.len();
                } else {
                    *pos = (*pos + count).min(bytes.len());
                }
            }
            'X' => {
                if is_bang {
                    if count > 1 {
                        let rem = *pos % count;
                        *pos = pos.saturating_sub(rem);
                    }
                } else {
                    *pos = pos.saturating_sub(count);
                }
            }
            '@' => {
                let gbase = *group_bases.last().unwrap_or(&0);
                if is_bang && !*u0_mode {
                    *pos = utf8_byte_to_char_idx(data_chars, gbase, count);
                } else {
                    *pos = gbase.saturating_add(count).min(bytes.len());
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn split_glob_words(pat: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = pat.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == '\\' && q == '"' {
                if let Some(nc) = chars.next() {
                    if matches!(nc, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
                        cur.push('\\');
                    }
                    cur.push(nc);
                }
            } else if c == q {
                quote = None;
            } else {
                if matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
                    cur.push('\\');
                }
                cur.push(c);
            }
            in_word = true;
            continue;
        }
        match c {
            ' ' | '\t' | '\n' | '\r' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\'' | '"' => {
                quote = Some(c);
                in_word = true;
            }
            '\\' => {
                in_word = true;
                if let Some(nc) = chars.next() {
                    if matches!(nc, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
                        cur.push('\\');
                    }
                    cur.push(nc);
                }
            }
            other => {
                cur.push(other);
                in_word = true;
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    words
}

#[cold]
#[inline(never)]
fn expand_glob_braces(
    pat: &str,
    out: &mut Vec<String>,
    rec_depth: usize,
    max_items: usize,
    max_bytes: usize,
    total_bytes: &mut usize,
) -> VmResult<()> {
    const MAX_GLOB_BRACE_DEPTH: usize = 64;
    if rec_depth >= MAX_GLOB_BRACE_DEPTH {
        if out.len() >= max_items || total_bytes.saturating_add(pat.len()) > max_bytes {
            return Err("Out of memory during glob expansion\n".to_owned());
        }
        *total_bytes += pat.len();
        out.push(pat.to_owned());
        return Ok(());
    }
    let bytes = pat.as_bytes();
    let mut i = 0usize;
    let mut open_idx = None;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == b'{' {
            open_idx = Some(i);
            break;
        }
        i += 1;
    }
    let Some(start) = open_idx else {
        if out.len() >= max_items || total_bytes.saturating_add(pat.len()) > max_bytes {
            return Err("Out of memory during glob expansion\n".to_owned());
        }
        *total_bytes += pat.len();
        out.push(pat.to_owned());
        return Ok(());
    };
    let mut depth = 0usize;
    let mut parts: Vec<(usize, usize)> = Vec::new();
    let mut part_start = start + 1;
    let mut close_idx = None;
    let mut j = start;
    while j < bytes.len() {
        if bytes[j] == b'\\' {
            j += 2;
            continue;
        }
        match bytes[j] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    parts.push((part_start, j));
                    close_idx = Some(j);
                    break;
                }
            }
            b',' if depth == 1 => {
                parts.push((part_start, j));
                part_start = j + 1;
            }
            _ => {}
        }
        j += 1;
    }
    let Some(end) = close_idx else {
        if out.len() >= max_items || total_bytes.saturating_add(pat.len()) > max_bytes {
            return Err("Out of memory during glob expansion\n".to_owned());
        }
        *total_bytes += pat.len();
        out.push(pat.to_owned());
        return Ok(());
    };
    let prefix = &pat[..start];
    let suffix = &pat[end + 1..];
    for (ps, pe) in parts {
        if out.len() >= max_items {
            return Err("Out of memory during glob expansion\n".to_owned());
        }
        let need = prefix.len().saturating_add(pe - ps).saturating_add(suffix.len());
        if need > max_bytes {
            return Err("Out of memory during glob expansion\n".to_owned());
        }
        let mut combined = String::new();
        combined
            .try_reserve(need)
            .map_err(|_| "Out of memory during glob expansion\n".to_owned())?;
        combined.push_str(prefix);
        combined.push_str(&pat[ps..pe]);
        combined.push_str(suffix);
        expand_glob_braces(&combined, out, rec_depth + 1, max_items, max_bytes, total_bytes)?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn glob_unescape_and_has_meta(pat: &str) -> (String, bool) {
    let mut unescaped = String::with_capacity(pat.len());
    let mut has_meta = false;
    let mut chars = pat.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(nc) = chars.next() {
                unescaped.push(nc);
            } else {
                unescaped.push('\\');
            }
        } else {
            if matches!(c, '*' | '?' | '[') {
                has_meta = true;
            }
            unescaped.push(c);
        }
    }
    (unescaped, has_meta)
}

#[cold]
#[inline(never)]
fn simple_glob_one(sysops: &dyn SysOps, pat: &str, allow_tilde: bool) -> Vec<String> {
    if allow_tilde && (pat == "~" || pat.starts_with("~/")) {
        if let Ok(Some(home)) = sysops.env_var("HOME") {
            let expanded = if pat == "~" {
                home
            } else {
                format!("{}{}", home.trim_end_matches('/'), &pat[1..])
            };
            return simple_glob_one(sysops, &expanded, false);
        }
    }
    let (unescaped, has_meta) = glob_unescape_and_has_meta(pat);
    if !has_meta {
        return vec![unescaped];
    }
    let dir = std::path::Path::new(pat)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let file_pat = std::path::Path::new(pat)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| pat.to_owned());
    let match_dot = file_pat.starts_with('.');

    // Convert glob `*`, `?`, `[...]` to regex
    let mut rx_s = String::from("^");
    let mut chars = file_pat.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(nc) = chars.next() {
                    if matches!(nc, '.' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\' | '*' | '?') {
                        rx_s.push('\\');
                    }
                    rx_s.push(nc);
                }
            }
            '*' => rx_s.push_str(".*"),
            '?' => rx_s.push('.'),
            '[' => {
                rx_s.push('[');
                if matches!(chars.peek(), Some('!' | '^')) {
                    chars.next();
                    rx_s.push('^');
                }
                while let Some(cc) = chars.next() {
                    if cc == ']' {
                        rx_s.push(']');
                        break;
                    }
                    if cc == '\\' {
                        rx_s.push('\\');
                        if let Some(nc) = chars.next() {
                            rx_s.push(nc);
                        }
                    } else {
                        rx_s.push(cc);
                    }
                }
            }
            '.' | '+' | '(' | ')' | ']' | '{' | '}' | '^' | '$' | '|' => {
                rx_s.push('\\');
                rx_s.push(c);
            }
            other => rx_s.push(other),
        }
    }
    rx_s.push('$');
    let Ok(rx) = regex::Regex::new(&rx_s) else {
        return Vec::new();
    };
    let Ok(rd) = sysops.read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd {
        let Some(fname) = ent.file_name() else {
            continue;
        };
        let name = fname.to_string_lossy().into_owned();
        if !match_dot && name.starts_with('.') {
            continue;
        }
        if rx.is_match(&name) {
            if dir == std::path::Path::new(".") && !pat.starts_with("./") {
                out.push(name);
            } else {
                out.push(dir.join(name).to_string_lossy().into_owned());
            }
        }
    }
    out.sort();
    out
}

#[cold]
#[inline(never)]
fn simple_glob(
    sysops: &dyn SysOps,
    pat: &str,
    max_items: usize,
    max_bytes: usize,
) -> VmResult<Vec<String>> {
    let words = split_glob_words(pat);
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    for word in words {
        let mut expanded = Vec::new();
        expand_glob_braces(&word, &mut expanded, 0, max_items, max_bytes, &mut total_bytes)?;
        for item in expanded {
            for res in simple_glob_one(sysops, &item, true) {
                if out.len() >= max_items {
                    return Err("Out of memory during glob expansion\n".to_owned());
                }
                out.push(res);
            }
        }
    }
    Ok(out)
}

/// Convert Unix epoch seconds to UTC broken-down time (Howard Hinnant civil-from-days).
#[cold]
#[inline(never)]
fn epoch_to_tm(secs: i64) -> (i64, i64, i64, i64, i64, i64, i64, i64) {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;
    let wday = (days + 4).rem_euclid(7);

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let mday = doy - (153 * mp + 2) / 5 + 1;
    let mon = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mon <= 2 { y + 1 } else { y };
    let is_leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let yday = if mon >= 3 { doy + 59 + i64::from(is_leap) } else { doy - 306 };
    (sec, min, hour, mday, mon - 1, year - 1900, wday, yday)
}


#[cold]
#[inline(never)]
fn write_lvalue_cell_str(vm: &mut Vm, cell_val: Value, s: String) -> VmResult<()> {
    let new_v = vm.heap.alloc_str(s);
    let res = store_scalar_arg(vm, cell_val, new_v);
    vm.heap.release(new_v);
    res
}

#[cold]
#[inline(never)]
fn builtin_rewinddir(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let Some(&fh) = args.first() else {
        set_os_errno(vm, 9);
        return Ok(Value::FALSE);
    };
    let Some(io_id) = resolve_io_id_ext(vm, fh) else {
        set_os_errno(vm, 9);
        return Ok(Value::FALSE);
    };
    if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
        if let IoInner::DirRead(_, ref mut pos) = io.inner {
            *pos = 0;
            return Ok(Value::ONE);
        }
    }
    set_os_errno(vm, 9);
    Ok(Value::FALSE)
}

#[cold]
#[inline(never)]
fn builtin_seekdir(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let Some(&fh) = args.first() else {
        set_os_errno(vm, 9);
        return Ok(Value::FALSE);
    };
    let new_pos = args.get(1).map(|v| v.to_i64(&vm.heap).max(0) as usize).unwrap_or(0);
    let Some(io_id) = resolve_io_id_ext(vm, fh) else {
        set_os_errno(vm, 9);
        return Ok(Value::FALSE);
    };
    if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
        if let IoInner::DirRead(ref entries, ref mut pos) = io.inner {
            *pos = new_pos.min(entries.len());
            return Ok(Value::ONE);
        }
    }
    set_os_errno(vm, 9);
    Ok(Value::FALSE)
}

#[cold]
#[inline(never)]
fn builtin_telldir(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let Some(&fh) = args.first() else {
        set_os_errno(vm, 9);
        return Ok(Value::from_i48_unchecked(-1));
    };
    let Some(io_id) = resolve_io_id_ext(vm, fh) else {
        set_os_errno(vm, 9);
        return Ok(Value::from_i48_unchecked(-1));
    };
    if let Some(HeapObj::Io(io)) = vm.heap.get(io_id) {
        if let IoInner::DirRead(_, pos) = io.inner {
            return Ok(Value::from_i64(pos as i64, &mut vm.heap));
        }
    }
    set_os_errno(vm, 9);
    Ok(Value::from_i48_unchecked(-1))
}

#[cold]
#[inline(never)]
fn builtin_times(vm: &mut Vm, ctx: Context) -> VmResult<Value> {
    let (u, s, cu, cs) = vm.sysops.times().unwrap_or((0.0, 0.0, 0.0, 0.0));
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.push(Value::from_f64(u));
        vm.list_buf.push(Value::from_f64(s));
        vm.list_buf.push(Value::from_f64(cu));
        vm.list_buf.push(Value::from_f64(cs));
        vm.list_written = true;
    }
    Ok(Value::from_f64(u))
}

#[cold]
#[inline(never)]
fn decode_ext_utf8_from_chars(data_chars: &[char], pos: &mut usize) -> Option<u64> {
    if *pos + 4 >= data_chars.len()
        || data_chars[*pos] != '\u{10FFFE}'
        || data_chars[*pos + 1] != '\u{10FFFF}'
        || data_chars[*pos + 2] != '\u{10FFFE}'
    {
        return None;
    }
    let mut k = *pos + 3;
    let mut cp = 0u64;
    let mut digits = 0usize;
    while k < data_chars.len() && data_chars[k] != '\u{10FFFF}' {
        let d = data_chars[k].to_digit(16)? as u64;
        digits += 1;
        if digits > 16 {
            return None;
        }
        cp = (cp << 4) | d;
        k += 1;
    }
    if digits == 0 || k >= data_chars.len() || data_chars[k] != '\u{10FFFF}' {
        return None;
    }
    *pos = k + 1;
    Some(cp)
}

#[cold]
#[inline(never)]
fn builtin_ioctl(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 2 {
        set_os_errno(vm, 22);
        return Ok(Value::UNDEF);
    }
    if vm.taint_mode != 0 {
        check_taint_args(vm, args, "dependency in ioctl")?;
    }
    let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
        set_os_errno(vm, 9);
        return Ok(Value::UNDEF);
    };
    let (req_f, req_t) = arg_to_f64_tainted(vm, args[1])?;
    if vm.taint_mode != 0 && req_t {
        vm.check_taint_op("dependency in ioctl")?;
    }
    let req = if !vm.overloads.is_empty() && vm.is_overloaded(args[1]) {
        req_f as i64 as usize
    } else {
        args[1].to_i64(&vm.heap) as usize
    };
    let fd_opt = match vm.heap.get(io_id) {
        Some(HeapObj::Io(io)) => io.fileno(),
        _ => None,
    };
    let Some(fd) = fd_opt else {
        set_os_errno(vm, 9);
        return Ok(Value::UNDEF);
    };
    if let Some(&arg2) = args.get(2) {
        if !arg2.is_heap() && !arg2.is_small_str() && !arg2.is_undef() {
            let iv = arg2.to_i64(&vm.heap) as usize;
            return match vm.sysops.ioctl(fd, req, IoctlArg::Int(iv)) {
                Ok(0) => Ok(vm.heap.alloc_str("0 but true".to_owned())),
                Ok(rc) => Ok(Value::from_i64(rc as i64, &mut vm.heap)),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            };
        }
        let (cur, cur_owned) = read_lvalue_slot_maybe_tied(vm, arg2)?;
        let res = (|| -> VmResult<Value> {
            if vm.taint_mode != 0 && vm.is_value_tainted(cur) {
                vm.check_taint_op("dependency in ioctl")?;
            }
            if !vm.overloads.is_empty()
                && vm.is_overloaded(cur)
                && vm.find_overload(cur, "\"\"").is_none()
                && vm.find_overload(cur, "0+").is_some()
            {
                let (f, t) = arg_to_f64_tainted(vm, cur)?;
                if vm.taint_mode != 0 && t {
                    vm.check_taint_op("dependency in ioctl")?;
                }
                let iv = if f.is_finite() { f.trunc() as i64 as usize } else { 0 };
                return match vm.sysops.ioctl(fd, req, IoctlArg::Int(iv)) {
                    Ok(0) => Ok(vm.heap.alloc_str("0 but true".to_owned())),
                    Ok(rc) => Ok(Value::from_i64(rc as i64, &mut vm.heap)),
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        Ok(Value::UNDEF)
                    }
                };
            }
            if !cur.is_heap() && !cur.is_small_str() && !cur.is_undef() {
                let iv = cur.to_i64(&vm.heap) as usize;
                return match vm.sysops.ioctl(fd, req, IoctlArg::Int(iv)) {
                    Ok(0) => Ok(vm.heap.alloc_str("0 but true".to_owned())),
                    Ok(rc) => Ok(Value::from_i64(rc as i64, &mut vm.heap)),
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        Ok(Value::UNDEF)
                    }
                };
            }
            let (cur_s, cur_t) = arg_to_pathname_tainted(vm, cur)?;
            if vm.taint_mode != 0 && cur_t {
                vm.check_taint_op("dependency in ioctl")?;
            }
            let mut raw = perl_str_to_raw_bytes(&cur_s, false);
            let orig_len = raw.len();
            if raw.len() < 256 {
                raw.resize(256, 0);
            }
            match vm.sysops.ioctl(fd, req, IoctlArg::Buf(&mut raw)) {
                Ok(rc) => {
                    let keep_len = if orig_len > 0 { orig_len } else { raw.len() };
                    raw.truncate(keep_len);
                    let nv = vm.heap.alloc_str(raw_bytes_to_perl_str(&raw));
                    let wres = write_lvalue_slot_maybe_tied(vm, arg2, nv);
                    vm.heap.release(nv);
                    wres?;
                    if rc == 0 {
                        Ok(vm.heap.alloc_str("0 but true".to_owned()))
                    } else {
                        Ok(Value::from_i64(rc as i64, &mut vm.heap))
                    }
                }
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        })();
        if cur_owned {
            vm.heap.release(cur);
        }
        return res;
    }
    match vm.sysops.ioctl(fd, req, IoctlArg::Int(0)) {
        Ok(0) => Ok(vm.heap.alloc_str("0 but true".to_owned())),
        Ok(rc) => Ok(Value::from_i64(rc as i64, &mut vm.heap)),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::UNDEF)
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_syscall(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if vm.taint_mode != 0 {
        check_taint_args(vm, args, "dependency in syscall")?;
    }
    let Some(&num_v) = args.first() else {
        set_os_errno(vm, 22);
        return Ok(Value::from_i48_unchecked(-1));
    };
    let (num_f, num_t) = arg_to_f64_tainted(vm, num_v)?;
    if vm.taint_mode != 0 && num_t {
        vm.check_taint_op("dependency in syscall")?;
    }
    let num = if !vm.overloads.is_empty() && vm.is_overloaded(num_v) {
        num_f as i64 as isize
    } else {
        num_v.to_i64(&vm.heap) as isize
    };
    let mut owned_bufs: Vec<Vec<u8>> = Vec::new();
    let mut raw_args: Vec<usize> = Vec::new();
    for &a in args.iter().skip(1).take(6) {
        if !a.is_heap() && !a.is_small_str() && !a.is_undef() {
            raw_args.push(a.to_i64(&vm.heap) as usize);
        } else {
            let (s, st) = arg_to_pathname_tainted(vm, a)?;
            if vm.taint_mode != 0 && st {
                vm.check_taint_op("dependency in syscall")?;
            }
            let mut b = perl_str_to_raw_bytes(&s, false);
            b.push(0);
            let ptr = b.as_ptr() as usize;
            owned_bufs.push(b);
            raw_args.push(ptr);
        }
    }
    let _keep_alive = &owned_bufs;
    match vm.sysops.syscall(num, &raw_args) {
        Ok(rc) => Ok(Value::from_i64(rc as i64, &mut vm.heap)),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::from_i48_unchecked(-1))
        }
    }
}

#[cold]
#[inline(never)]
fn pw_to_perl(
    vm: &mut Vm,
    entry: Option<crate::perlfunc_ext::PwEntry>,
    ctx: Context,
    scalar_is_uid: bool,
) -> Value {
    let Some(e) = entry else {
        if ctx == Context::List {
            vm.list_buf.clear();
            vm.list_written = true;
        }
        return Value::UNDEF;
    };
    if ctx == Context::List {
        vm.list_buf.clear();
        let passwd_v = vm.heap.alloc_str(e.passwd);
        let gcos_v = vm.heap.alloc_str(e.gcos);
        let shell_v = vm.heap.alloc_str(e.shell);
        let vals = [
            vm.heap.alloc_str(e.name),
            taint_fresh_str(vm, passwd_v),
            Value::from_i64(e.uid as i64, &mut vm.heap),
            Value::from_i64(e.gid as i64, &mut vm.heap),
            vm.heap.alloc_str(e.quota),
            vm.heap.alloc_str(e.comment),
            taint_fresh_str(vm, gcos_v),
            vm.heap.alloc_str(e.dir),
            taint_fresh_str(vm, shell_v),
        ];
        vm.list_buf.extend_from_slice(&vals);
        vm.list_written = true;
        return Value::from_i48_unchecked(vals.len() as i64);
    }
    if scalar_is_uid {
        Value::from_i64(e.uid as i64, &mut vm.heap)
    } else {
        vm.heap.alloc_str(e.name)
    }
}

#[cold]
#[inline(never)]
fn gr_to_perl(
    vm: &mut Vm,
    entry: Option<crate::perlfunc_ext::GrEntry>,
    ctx: Context,
    scalar_is_gid: bool,
) -> Value {
    let Some(e) = entry else {
        if ctx == Context::List {
            vm.list_buf.clear();
            vm.list_written = true;
        }
        return Value::UNDEF;
    };
    if ctx == Context::List {
        vm.list_buf.clear();
        let vals = [
            vm.heap.alloc_str(e.name),
            vm.heap.alloc_str(e.passwd),
            Value::from_i64(e.gid as i64, &mut vm.heap),
            vm.heap.alloc_str(e.members),
        ];
        vm.list_buf.extend_from_slice(&vals);
        vm.list_written = true;
        return Value::from_i48_unchecked(vals.len() as i64);
    }
    if scalar_is_gid {
        Value::from_i64(e.gid as i64, &mut vm.heap)
    } else {
        vm.heap.alloc_str(e.name)
    }
}

#[cold]
#[inline(never)]
fn host_to_perl(
    vm: &mut Vm,
    entry: Option<crate::perlfunc_ext::HostEntry>,
    ctx: Context,
    scalar_is_addr: bool,
) -> Value {
    let Some(e) = entry else {
        if ctx == Context::List {
            vm.list_buf.clear();
            vm.list_written = true;
        }
        return Value::UNDEF;
    };
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.push(vm.heap.alloc_str(e.name));
        vm.list_buf.push(vm.heap.alloc_str(e.aliases));
        vm.list_buf.push(Value::from_i64(e.addrtype as i64, &mut vm.heap));
        vm.list_buf.push(Value::from_i64(e.length as i64, &mut vm.heap));
        for ip in e.addrs {
            vm.list_buf.push(vm.heap.alloc_str(raw_bytes_to_perl_str(&ip)));
        }
        vm.list_written = true;
        return Value::from_i64(vm.list_buf.len() as i64, &mut vm.heap);
    }
    if scalar_is_addr {
        e.addrs
            .first()
            .map(|ip| vm.heap.alloc_str(raw_bytes_to_perl_str(ip)))
            .unwrap_or(Value::UNDEF)
    } else {
        vm.heap.alloc_str(e.name)
    }
}

#[cold]
#[inline(never)]
fn net_to_perl(
    vm: &mut Vm,
    entry: Option<crate::perlfunc_ext::NetEntry>,
    ctx: Context,
    scalar_is_net: bool,
) -> Value {
    let Some(e) = entry else {
        if ctx == Context::List {
            vm.list_buf.clear();
            vm.list_written = true;
        }
        return Value::UNDEF;
    };
    if ctx == Context::List {
        vm.list_buf.clear();
        let vals = [
            vm.heap.alloc_str(e.name),
            vm.heap.alloc_str(e.aliases),
            Value::from_i64(e.addrtype as i64, &mut vm.heap),
            Value::from_i64(e.net as i64, &mut vm.heap),
        ];
        vm.list_buf.extend_from_slice(&vals);
        vm.list_written = true;
        return Value::from_i48_unchecked(vals.len() as i64);
    }
    if scalar_is_net {
        Value::from_i64(e.net as i64, &mut vm.heap)
    } else {
        vm.heap.alloc_str(e.name)
    }
}

#[cold]
#[inline(never)]
fn proto_to_perl(
    vm: &mut Vm,
    entry: Option<crate::perlfunc_ext::ProtoEntry>,
    ctx: Context,
    scalar_is_num: bool,
) -> Value {
    let Some(e) = entry else {
        if ctx == Context::List {
            vm.list_buf.clear();
            vm.list_written = true;
        }
        return Value::UNDEF;
    };
    if ctx == Context::List {
        vm.list_buf.clear();
        let vals = [
            vm.heap.alloc_str(e.name),
            vm.heap.alloc_str(e.aliases),
            Value::from_i64(e.proto as i64, &mut vm.heap),
        ];
        vm.list_buf.extend_from_slice(&vals);
        vm.list_written = true;
        return Value::from_i48_unchecked(vals.len() as i64);
    }
    if scalar_is_num {
        Value::from_i64(e.proto as i64, &mut vm.heap)
    } else {
        vm.heap.alloc_str(e.name)
    }
}

#[cold]
#[inline(never)]
fn serv_to_perl(
    vm: &mut Vm,
    entry: Option<crate::perlfunc_ext::ServEntry>,
    ctx: Context,
    scalar_is_port: bool,
) -> Value {
    let Some(e) = entry else {
        if ctx == Context::List {
            vm.list_buf.clear();
            vm.list_written = true;
        }
        return Value::UNDEF;
    };
    if ctx == Context::List {
        vm.list_buf.clear();
        let vals = [
            vm.heap.alloc_str(e.name),
            vm.heap.alloc_str(e.aliases),
            Value::from_i64(e.port as i64, &mut vm.heap),
            vm.heap.alloc_str(e.proto),
        ];
        vm.list_buf.extend_from_slice(&vals);
        vm.list_written = true;
        return Value::from_i48_unchecked(vals.len() as i64);
    }
    if scalar_is_port {
        Value::from_i64(e.port as i64, &mut vm.heap)
    } else {
        vm.heap.alloc_str(e.name)
    }
}

#[cold]
#[inline(never)]
fn builtin_shmctl(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let id = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
    let cmd = args.get(1).map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
    let use_buf = args
        .get(2)
        .map(|&v| !read_lvalue_slot(vm, v).is_undef() || matches!(v.as_heap().and_then(|id| vm.heap.get(id)), Some(HeapObj::ScalarCell(_))))
        .unwrap_or(false)
        && cmd != 0; // IPC_RMID = 0 passes NULL
    let mut buf = if use_buf {
        let cur = read_lvalue_slot(vm, args[2]);
        let mut b = if cur.is_undef() {
            Vec::new()
        } else {
            perl_str_to_raw_bytes(&cur.to_perl_string(&vm.heap, &vm.interner), false)
        };
        if b.len() < 256 {
            b.resize(256, 0);
        }
        b
    } else {
        Vec::new()
    };
    let res = vm.sysops.shm_op(ShmOp::Ctl {
        id,
        cmd,
        buf: if use_buf { Some(&mut buf) } else { None },
    });
    match res {
        Ok(IpcOutput::Int(rc)) => {
            if use_buf {
                if let Some(&cell) = args.get(2) {
                    let nv = vm.heap.alloc_str(raw_bytes_to_perl_str(&buf));
                    let wres = write_lvalue_slot(vm, cell, nv);
                    vm.heap.release(nv);
                    wres?;
                }
            }
            if rc == 0 {
                Ok(vm.heap.alloc_str("0 but true".to_owned()))
            } else {
                Ok(Value::from_i64(rc as i64, &mut vm.heap))
            }
        }
        Ok(_) => Ok(Value::UNDEF),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::UNDEF)
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_shmread(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 4 {
        set_os_errno(vm, 22);
        return Ok(Value::FALSE);
    }
    let id = args[0].to_i64(&vm.heap) as i32;
    let pos_i = args[2].to_i64(&vm.heap);
    let size_i = args[3].to_i64(&vm.heap);
    if pos_i < 0 || size_i < 0 {
        set_os_errno(vm, 22);
        return Ok(Value::FALSE);
    }
    let pos = pos_i as usize;
    let size = size_i as usize;
    match vm.sysops.shm_op(ShmOp::Read { id, pos, size }) {
        Ok(IpcOutput::Bytes(bytes)) => {
            let new_v = vm.heap.alloc_str(raw_bytes_to_perl_str(&bytes));
            let new_v = taint_fresh_str(vm, new_v);
            if let Some(cid) = args[1].as_ref_target(&vm.heap).or_else(|| args[1].as_heap()) {
                if matches!(vm.heap.get(cid), Some(HeapObj::ScalarCell(_))) {
                    if vm.tied_scalars.contains_live(cid, &vm.heap) {
                        let old = vm.read_cell_maybe_tied(cid)?;
                        vm.heap.release(old);
                        vm.write_cell_maybe_tied(cid, new_v)?;
                        vm.heap.release(new_v);
                        return Ok(Value::ONE);
                    }
                }
            }
            let res = store_lvalue_arg_maybe_tied(vm, args[1], new_v);
            vm.heap.release(new_v);
            res?;
            Ok(Value::ONE)
        }
        Ok(_) => Ok(Value::FALSE),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::FALSE)
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_shmwrite(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 4 {
        set_os_errno(vm, 22);
        return Ok(Value::FALSE);
    }
    let id = args[0].to_i64(&vm.heap) as i32;
    let data = perl_str_to_raw_bytes(&args[1].to_perl_string(&vm.heap, &vm.interner), false);
    let pos_i = args[2].to_i64(&vm.heap);
    let size_i = args[3].to_i64(&vm.heap);
    if pos_i < 0 || size_i < 0 {
        set_os_errno(vm, 22);
        return Ok(Value::FALSE);
    }
    let pos = pos_i as usize;
    let size = size_i as usize;
    match vm.sysops.shm_op(ShmOp::Write { id, data: &data, pos, size }) {
        Ok(_) => Ok(Value::ONE),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::FALSE)
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_msgctl(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let id = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
    let cmd = args.get(1).map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
    let use_buf = args
        .get(2)
        .map(|&v| !read_lvalue_slot(vm, v).is_undef() || matches!(v.as_heap().and_then(|id| vm.heap.get(id)), Some(HeapObj::ScalarCell(_))))
        .unwrap_or(false)
        && cmd != 0;
    let mut buf = if use_buf {
        let cur = read_lvalue_slot(vm, args[2]);
        let mut b = if cur.is_undef() {
            Vec::new()
        } else {
            perl_str_to_raw_bytes(&cur.to_perl_string(&vm.heap, &vm.interner), false)
        };
        if b.len() < 256 {
            b.resize(256, 0);
        }
        b
    } else {
        Vec::new()
    };
    let res = vm.sysops.msg_op(MsgOp::Ctl {
        id,
        cmd,
        buf: if use_buf { Some(&mut buf) } else { None },
    });
    match res {
        Ok(IpcOutput::Int(rc)) => {
            if use_buf {
                if let Some(&cell) = args.get(2) {
                    let nv = vm.heap.alloc_str(raw_bytes_to_perl_str(&buf));
                    let wres = write_lvalue_slot(vm, cell, nv);
                    vm.heap.release(nv);
                    wres?;
                }
            }
            if rc == 0 {
                Ok(vm.heap.alloc_str("0 but true".to_owned()))
            } else {
                Ok(Value::from_i64(rc as i64, &mut vm.heap))
            }
        }
        Ok(_) => Ok(Value::UNDEF),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::UNDEF)
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_msgrcv(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 5 {
        set_os_errno(vm, 22);
        return Ok(Value::FALSE);
    }
    let id = args[0].to_i64(&vm.heap) as i32;
    let size_i = args[2].to_i64(&vm.heap);
    if size_i < 0 {
        set_os_errno(vm, 22);
        return Ok(Value::FALSE);
    }
    let size = size_i as usize;
    let mtype = args[3].to_i64(&vm.heap) as isize;
    let flags = args[4].to_i64(&vm.heap) as i32;
    match vm.sysops.msg_op(MsgOp::Rcv { id, size, mtype, flags }) {
        Ok(IpcOutput::Bytes(bytes)) => {
            let new_v = vm.heap.alloc_str(raw_bytes_to_perl_str(&bytes));
            let new_v = taint_fresh_str(vm, new_v);
            let res = store_lvalue_arg_maybe_tied(vm, args[1], new_v);
            vm.heap.release(new_v);
            res?;
            Ok(Value::ONE)
        }
        Ok(_) => Ok(Value::FALSE),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::FALSE)
        }
    }
}

#[cold]
#[inline(never)]
fn formline_fetch_field(vm: &mut Vm, arg_v: Option<Value>) -> VmResult<(String, bool, bool, bool)> {
    let Some(v) = arg_v else {
        return Ok((String::new(), false, false, false));
    };
    let mut is_tainted = vm.taint_mode != 0 && vm.is_value_tainted(v);
    let (eff, owned) = read_lvalue_arg_maybe_tied(vm, v)?;
    is_tainted |= vm.taint_mode != 0 && vm.is_value_tainted(eff);
    let is_def = eff.is_defined(&vm.heap);
    let mut is_u = crate::stdlib::is_utf8_flagged(vm, eff);
    let s = if !vm.overloads.is_empty() && vm.is_overloaded(eff) {
        if let Some(res) = vm.call_unary_overload(eff, "\"\"") {
            let rv = match res {
                Ok(val) => val,
                Err(e) => {
                    if owned {
                        vm.heap.release(eff);
                    }
                    return Err(e);
                }
            };
            is_tainted |= vm.taint_mode != 0 && vm.is_value_tainted(rv);
            is_u = crate::stdlib::is_utf8_flagged(vm, rv);
            let out = rv.to_perl_string(&vm.heap, &vm.interner).into_owned();
            vm.heap.release(rv);
            out
        } else {
            eff.to_perl_string(&vm.heap, &vm.interner).into_owned()
        }
    } else {
        eff.to_perl_string(&vm.heap, &vm.interner).into_owned()
    };
    if owned {
        vm.heap.release(eff);
    }
    Ok((s, is_u, is_def, is_tainted))
}

#[cold]
#[inline(never)]
fn formline_store_field(
    vm: &mut Vm,
    arg_v: Option<Value>,
    new_s: String,
    is_utf8: bool,
    is_tainted: bool,
) -> VmResult<()> {
    let Some(v) = arg_v else {
        return Ok(());
    };
    if let Some(id) = v.as_heap() {
        if matches!(vm.heap.get(id), Some(HeapObj::Glob(_))) {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
    }
    let mut nv = if is_utf8 || new_s.chars().any(|c| (c as u32) > 0xFF) {
        let sid = vm.heap.alloc(HeapObj::Str(new_s));
        let val = Value::from_heap(sid);
        crate::stdlib::mark_utf8_str_val(vm, val);
        val
    } else {
        vm.heap.alloc_str(new_s)
    };
    if is_tainted && vm.taint_mode != 0 {
        let tv = vm.taint_value(nv);
        vm.heap.release(nv);
        nv = tv;
    }
    let res = store_lvalue_arg_maybe_tied(vm, v, nv);
    vm.heap.release(nv);
    res
}

#[cold]
#[inline(never)]
fn formline_take_fill_chunk(slot: &mut String, width: usize) -> (String, bool) {
    if slot.is_empty() || width == 0 {
        *slot = String::new();
        return (String::new(), false);
    }
    let s = slot.as_str();
    if let Some(cr) = s.find('\r') {
        let before_cr = &s[..cr];
        if before_cr.chars().count() <= width {
            let chunk: String = before_cr
                .chars()
                .map(|c| if c.is_ascii_control() { ' ' } else { c })
                .collect::<String>()
                .trim_end_matches(' ')
                .to_owned();
            let mut rest = &s[cr + 1..];
            if let Some(after_lf) = rest.strip_prefix('\n') {
                rest = after_lf;
            }
            let new_slot = rest.trim_start_matches([' ', '\t', '\n']).to_owned();
            let has_more = !new_slot.trim().is_empty();
            *slot = new_slot;
            return (chunk, has_more);
        }
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= width {
        let chunk: String = chars
            .iter()
            .map(|&c| if c.is_ascii_control() { ' ' } else { c })
            .collect::<String>()
            .trim_end_matches(' ')
            .to_owned();
        *slot = String::new();
        return (chunk, false);
    }
    let mut break_idx = None;
    for idx in (0..=width).rev() {
        if idx > 0 && matches!(chars[idx], ' ' | '\t' | '\n' | '\r') {
            break_idx = Some((idx, idx + 1));
            break;
        }
        if chars[idx] == '-' {
            break_idx = Some((idx + 1, idx + 1));
            break;
        }
    }
    let (take_end, rest_start) = break_idx.unwrap_or((width, width));
    let chunk: String = chars[..take_end]
        .iter()
        .map(|&c| if c.is_ascii_control() { ' ' } else { c })
        .collect::<String>()
        .trim_end_matches(' ')
        .to_owned();
    let rest_str: String = chars[rest_start..].iter().collect();
    let new_slot = rest_str.trim_start_matches([' ', '\t', '\n']).to_owned();
    let has_more = !new_slot.trim().is_empty();
    *slot = new_slot;
    (chunk, has_more)
}

#[inline]
fn check_formline_budget(
    vm: &Vm,
    acc_prev_len: usize,
    out_len: usize,
    rendered_len: usize,
    add_len: usize,
) -> VmResult<()> {
    let pending = out_len.saturating_add(rendered_len).saturating_add(add_len);
    let total = acc_prev_len.saturating_add(pending);
    vm.check_str_budget(total)?;
    vm.check_heap_budget_add(pending)
}

#[cold]
#[inline(never)]
fn flush_formline_acc(vm: &mut Vm, out: &str, any_utf8: bool, any_tainted: bool) -> VmResult<()> {
    let acc_sym = vm.interner.intern("^A");
    let prev_v = vm.get_global_scalar(SymId::MAIN, acc_sym);
    let prev_utf8 = crate::stdlib::is_utf8_flagged(vm, prev_v);
    let prev_tainted = vm.taint_mode != 0 && vm.is_value_tainted(prev_v);
    let need_taint = vm.taint_mode != 0 && (any_tainted || prev_tainted);
    let need_utf8 = any_utf8 || prev_utf8 || out.chars().any(|c| (c as u32) > 0xFF);
    // Append into `$^A` in-place when uniquely owned (`rc == 1`) to avoid O(N^2) copy churn
    // across repeated `formline` calls (G58).
    if let Some(prev_id) = prev_v.as_heap() {
        if vm.heap.rc_of(prev_id) == 1 && (!need_taint || prev_tainted) {
            if let Some(HeapObj::Str(s)) = vm.heap.get(prev_id) {
                let combined_len = s.len().saturating_add(out.len());
                vm.check_str_budget(combined_len)?;
                let cap_need = if combined_len > s.capacity() {
                    combined_len.saturating_sub(s.capacity()).max(out.len())
                } else {
                    0
                };
                vm.check_heap_budget_add(cap_need)?;
                vm.heap.append_str_in_place(prev_id, out);
                if need_utf8 && !prev_utf8 {
                    crate::stdlib::mark_utf8_str_val(vm, prev_v);
                }
                return Ok(());
            }
        }
    }
    let prev = prev_v.to_perl_string(&vm.heap, &vm.interner);
    let combined_len = prev.len().saturating_add(out.len());
    vm.check_str_budget(combined_len)?;
    vm.check_heap_budget_add(combined_len)?;
    let mut combined = String::with_capacity(combined_len);
    combined.push_str(&prev);
    combined.push_str(out);
    let mut nv = if need_utf8 || prev.chars().any(|c| (c as u32) > 0xFF) {
        let sid = vm.heap.alloc(HeapObj::Str(combined));
        let v = Value::from_heap(sid);
        crate::stdlib::mark_utf8_str_val(vm, v);
        v
    } else {
        vm.heap.alloc_str(combined)
    };
    if need_taint {
        let tv = vm.taint_value(nv);
        if nv.is_heap() {
            vm.heap.release(nv);
        }
        nv = tv;
    }
    vm.set_global_scalar(SymId::MAIN, acc_sym, nv);
    vm.heap.release(nv);
    Ok(())
}

#[cold]
#[inline(never)]
fn builtin_formline(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let Some(&pic_v) = args.first() else {
        return Ok(Value::ONE);
    };
    let acc_sym = vm.interner.intern("^A");
    let acc_prev_len = vm
        .get_global_scalar(SymId::MAIN, acc_sym)
        .to_perl_string(&vm.heap, &vm.interner)
        .len();
    let in_bytes = is_cur_bytes_mode(vm);
    let mut any_tainted = vm.taint_mode != 0 && args.iter().any(|&a| vm.is_value_tainted(a));
    let (mut pic, mut pic_is_utf8, _, pic_tainted) = formline_fetch_field(vm, Some(pic_v))?;
    any_tainted |= pic_tainted;
    if in_bytes && (pic_is_utf8 || pic.chars().any(|c| (c as u32) > 0xFF)) {
        pic = raw_bytes_to_perl_str(pic.as_bytes());
        pic_is_utf8 = false;
    }
    let val_args = &args[1..];
    let mut out = String::new();
    let mut any_utf8 = pic_is_utf8;
    let mut val_idx = 0usize;

    for raw_line in pic.split_inclusive('\n') {
        let has_nl = raw_line.ends_with('\n');
        let line_body = if has_nl { &raw_line[..raw_line.len() - 1] } else { raw_line };
        let raw_chars: Vec<char> = line_body.chars().collect();
        let mut clean_chars = Vec::with_capacity(raw_chars.len());
        let mut repeat_until_empty = false;
        let mut suppress_if_blank = false;
        {
            let mut k = 0usize;
            while k < raw_chars.len() {
                if raw_chars[k] == '~' {
                    suppress_if_blank = true;
                    if k + 1 < raw_chars.len() && raw_chars[k + 1] == '~' {
                        repeat_until_empty = true;
                        clean_chars.push(' ');
                        clean_chars.push(' ');
                        k += 2;
                    } else {
                        clean_chars.push(' ');
                        k += 1;
                    }
                } else {
                    clean_chars.push(raw_chars[k]);
                    k += 1;
                }
            }
        }

        let start_val_idx = val_idx;
        let mut guard = 0usize;
        loop {
            guard += 1;
            if guard > 4096 {
                break;
            }
            val_idx = start_val_idx;
            let mut rendered = String::new();
            let mut any_nonblank_field = false;
            let mut any_fill_field = false;
            let mut any_numeric_at_field = false;
            let mut min_no_nl_len = 0usize;
            let chars = &clean_chars;
            let mut i = 0usize;
            while i < chars.len() {
                let c = chars[i];
                if c == '@' || c == '^' {
                    let is_fill = c == '^';
                    let next = chars.get(i + 1).copied();
                    if next == Some('*') {
                        let arg_v = val_args.get(val_idx).copied();
                        let (mut val_s, v_u8, _, v_tainted) = formline_fetch_field(vm, arg_v)?;
                        any_utf8 |= v_u8;
                        any_tainted |= v_tainted;
                        if is_fill {
                            any_fill_field = true;
                            if !val_s.is_empty() {
                                any_nonblank_field = true;
                                let (piece, rem) = if let Some(nl) = val_s.find('\n') {
                                    (&val_s[..nl], val_s[nl + 1..].to_owned())
                                } else {
                                    (val_s.as_str(), String::new())
                                };
                                check_formline_budget(
                                    vm,
                                    acc_prev_len,
                                    out.len(),
                                    rendered.len(),
                                    piece.len(),
                                )?;
                                rendered.push_str(piece);
                                if let Err(e) = formline_store_field(vm, arg_v, rem, v_u8, v_tainted) {
                                    check_formline_budget(vm, acc_prev_len, out.len(), 0, rendered.len())?;
                                    out.push_str(&rendered);
                                    flush_formline_acc(vm, &out, any_utf8, any_tainted)?;
                                    return Err(e);
                                }
                            }
                        } else {
                            if !val_s.is_empty() {
                                any_nonblank_field = true;
                            }
                            let piece = val_s.strip_suffix('\n').unwrap_or(&val_s);
                            check_formline_budget(
                                vm,
                                acc_prev_len,
                                out.len(),
                                rendered.len(),
                                piece.len(),
                            )?;
                            rendered.push_str(piece);
                            let _ = &mut val_s;
                        }
                        val_idx += 1;
                        i += 2;
                        min_no_nl_len = rendered.len();
                        continue;
                    }
                    let is_numeric = matches!(next, Some('#'))
                        || (next == Some('0') && chars.get(i + 2) == Some(&'#'))
                        || (next == Some('.') && chars.get(i + 2) == Some(&'#'));
                    if is_numeric {
                        let start = i;
                        i += 1;
                        if chars.get(i) == Some(&'0') {
                            i += 1;
                        }
                        let mut dot_pos = None;
                        while i < chars.len() {
                            let ch = chars[i];
                            if ch == '#' {
                                i += 1;
                            } else if ch == '.' && dot_pos.is_none() {
                                dot_pos = Some(i - start);
                                i += 1;
                            } else {
                                break;
                            }
                        }
                        let field_pic: String = chars[start..i].iter().collect();
                        let arg_v = val_args.get(val_idx).copied();
                        let (raw_val, v_u8, is_def, v_tainted) = formline_fetch_field(vm, arg_v)?;
                        any_utf8 |= v_u8;
                        any_tainted |= v_tainted;
                        val_idx += 1;
                        if is_fill && (!is_def || raw_val.is_empty()) {
                            check_formline_budget(
                                vm,
                                acc_prev_len,
                                out.len(),
                                rendered.len(),
                                i - start,
                            )?;
                            rendered.push_str(&" ".repeat(i - start));
                        } else {
                            if !is_fill {
                                any_numeric_at_field = true;
                            }
                            any_nonblank_field = true;
                            let mut one_val = [raw_val];
                            let formatted = crate::perlfunc_ext::format_picture(&field_pic, &mut one_val);
                            check_formline_budget(
                                vm,
                                acc_prev_len,
                                out.len(),
                                rendered.len(),
                                formatted.len(),
                            )?;
                            rendered.push_str(&formatted);
                        }
                        min_no_nl_len = rendered.len();
                        continue;
                    }
                    let start = i;
                    i += 1;
                    let align = if let Some(ch @ ('<' | '>' | '|')) = next {
                        while i < chars.len() && chars[i] == ch {
                            i += 1;
                        }
                        ch
                    } else {
                        '<'
                    };
                    let base_width = i - start;
                    let has_ellipsis = i + 2 < chars.len()
                        && chars[i] == '.'
                        && chars[i + 1] == '.'
                        && chars[i + 2] == '.';
                    if has_ellipsis {
                        i += 3;
                    }
                    let total_width = if has_ellipsis { base_width + 3 } else { base_width };
                    check_formline_budget(
                        vm,
                        acc_prev_len,
                        out.len(),
                        rendered.len(),
                        total_width,
                    )?;
                    let arg_v = val_args.get(val_idx).copied();
                    let (mut val_s, v_u8, _, v_tainted) = formline_fetch_field(vm, arg_v)?;
                    any_utf8 |= v_u8;
                    any_tainted |= v_tainted;
                    let mut pending_fill_store: Option<String> = None;
                    let (raw_val, overflowed) = if is_fill {
                        any_fill_field = true;
                        let orig = val_s.clone();
                        let (chunk, over) = formline_take_fill_chunk(&mut val_s, total_width);
                        if val_s != orig {
                            pending_fill_store = Some(val_s);
                        }
                        (chunk, over)
                    } else {
                        let (first_line, rest_after_nl) = match val_s.find('\n') {
                            Some(nl) => (&val_s[..nl], Some(&val_s[nl + 1..])),
                            None => (val_s.as_str(), None),
                        };
                        let line: String = first_line
                            .chars()
                            .map(|ch| if ch.is_ascii_control() { ' ' } else { ch })
                            .collect();
                        let over = line.chars().count() > total_width
                            || rest_after_nl.is_some_and(|rest| !rest.trim().is_empty());
                        (line, over)
                    };
                    if if is_fill { !raw_val.trim().is_empty() } else { !raw_val.is_empty() } {
                        any_nonblank_field = true;
                    }
                    val_idx += 1;
                    let right_pad = if has_ellipsis && overflowed {
                        if align == '<' {
                            let mut s: String = raw_val.chars().take(base_width).collect();
                            s.push_str("...");
                            let len = s.chars().count();
                            let pad = total_width.saturating_sub(len);
                            check_formline_budget(
                                vm,
                                acc_prev_len,
                                out.len(),
                                rendered.len(),
                                s.len().saturating_add(pad),
                            )?;
                            rendered.push_str(&s);
                            for _ in 0..pad {
                                rendered.push(' ');
                            }
                            0
                        } else {
                            let mut cell: Vec<char> = Vec::with_capacity(total_width);
                            let clipped: Vec<char> = raw_val.chars().take(total_width).collect();
                            let pad = total_width.saturating_sub(clipped.len());
                            let left = if align == '>' { pad } else { pad / 2 };
                            let right = pad - left;
                            cell.extend(std::iter::repeat_n(' ', left));
                            cell.extend(clipped);
                            cell.extend(std::iter::repeat_n(' ', right));
                            let start_dots = cell.len().saturating_sub(3);
                            for ch in &mut cell[start_dots..] {
                                *ch = '.';
                            }
                            let add_bytes: usize = cell.iter().map(|ch| ch.len_utf8()).sum();
                            check_formline_budget(
                                vm,
                                acc_prev_len,
                                out.len(),
                                rendered.len(),
                                add_bytes,
                            )?;
                            for ch in cell {
                                rendered.push(ch);
                            }
                            0
                        }
                    } else {
                        let display_val: String = if is_fill {
                            raw_val
                        } else {
                            raw_val.chars().take(total_width).collect()
                        };
                        let len = display_val.chars().count();
                        let pad = total_width.saturating_sub(len);
                        check_formline_budget(
                            vm,
                            acc_prev_len,
                            out.len(),
                            rendered.len(),
                            display_val.len().saturating_add(pad),
                        )?;
                        match align {
                            '<' => {
                                rendered.push_str(&display_val);
                                for _ in 0..pad {
                                    rendered.push(' ');
                                }
                                pad
                            }
                            '>' => {
                                for _ in 0..pad {
                                    rendered.push(' ');
                                }
                                rendered.push_str(&display_val);
                                0
                            }
                            '|' => {
                                let left = pad / 2;
                                let right = pad - left;
                                for _ in 0..left {
                                    rendered.push(' ');
                                }
                                rendered.push_str(&display_val);
                                for _ in 0..right {
                                    rendered.push(' ');
                                }
                                right
                            }
                            _ => {
                                rendered.push_str(&display_val);
                                0
                            }
                        }
                    };
                    min_no_nl_len = rendered.len().saturating_sub(right_pad);
                    if let Some(new_fill) = pending_fill_store {
                        if let Err(e) = formline_store_field(vm, arg_v, new_fill, v_u8, v_tainted) {
                            check_formline_budget(vm, acc_prev_len, out.len(), 0, rendered.len())?;
                            out.push_str(&rendered);
                            flush_formline_acc(vm, &out, any_utf8, any_tainted)?;
                            return Err(e);
                        }
                    }
                    continue;
                }
                check_formline_budget(
                    vm,
                    acc_prev_len,
                    out.len(),
                    rendered.len(),
                    c.len_utf8(),
                )?;
                rendered.push(c);
                if c != ' ' && c != '\t' {
                    min_no_nl_len = rendered.len();
                }
                i += 1;
            }

            if repeat_until_empty && !any_fill_field && any_numeric_at_field {
                return Err(vm.err_at("Repeated format line will never terminate"));
            }
            if suppress_if_blank && !any_nonblank_field {
                break;
            }
            if has_nl {
                let trimmed = rendered.trim_end_matches([' ', '\t']);
                check_formline_budget(vm, acc_prev_len, out.len(), 0, trimmed.len().saturating_add(1))?;
                out.push_str(trimmed);
                out.push('\n');
            } else {
                let mut end = rendered.len();
                let rb = rendered.as_bytes();
                while end > min_no_nl_len && matches!(rb[end - 1], b' ' | b'\t') {
                    end -= 1;
                }
                check_formline_budget(vm, acc_prev_len, out.len(), 0, end)?;
                out.push_str(&rendered[..end]);
            }
            if !repeat_until_empty || !any_fill_field {
                break;
            }
        }
    }

    flush_formline_acc(vm, &out, any_utf8, any_tainted)?;
    Ok(Value::ONE)
}

#[derive(Clone)]
struct FhFormatState {
    lines_left: i64,
    page_num: i64,
    initialized: bool,
    fmt_name: Option<String>,
    top_name: Option<String>,
    lines_per_page: Option<i64>,
}

#[inline(never)]
fn resolve_fh_format_key(vm: &Vm, fh_opt: Option<Value>) -> (usize, u32, u32) {
    let eff = fh_opt.or(vm.selected_fh_ret);
    if let Some(f) = eff {
        if let Some(gid) = extract_glob_gc_id(vm, f) {
            return (vm as *const Vm as usize, gid.0, vm.heap.slot_gen(gid));
        }
        let f_deref = f.deref_cell(&vm.heap);
        if f_deref.as_ref_target(&vm.heap).is_none()
            && !f_deref
                .as_heap()
                .is_some_and(|id| matches!(vm.heap.get(id), Some(HeapObj::Io(_) | HeapObj::Glob(_))))
        {
            let s = f_deref.to_perl_string(&vm.heap, &vm.interner);
            let s_clean = s.strip_prefix('*').unwrap_or(&s);
            if !s_clean.is_empty() && !s_clean.starts_with("GLOB(") && !s_clean.starts_with("IO::") {
                let (pkg, sym) = if let Some(pos) = s_clean.rfind("::") {
                    let p = &s_clean[..pos];
                    let n = &s_clean[pos + 2..];
                    (
                        if p.is_empty() { Some(SymId::MAIN) } else { vm.interner.get(p) },
                        vm.interner.get(n),
                    )
                } else if matches!(s_clean, "STDIN" | "STDOUT" | "STDERR" | "ARGV" | "ARGVOUT") {
                    (Some(SymId::MAIN), vm.interner.get(s_clean))
                } else {
                    (Some(vm.current_package()), vm.interner.get(s_clean))
                };
                if let (Some(p), Some(n)) = (pkg, sym) {
                    if let Some(&gid) = vm.stashes.get(&(p, n)) {
                        return (vm as *const Vm as usize, gid.0, vm.heap.slot_gen(gid));
                    }
                    if p != SymId::MAIN {
                        if let Some(&gid) = vm.stashes.get(&(SymId::MAIN, n)) {
                            return (vm as *const Vm as usize, gid.0, vm.heap.slot_gen(gid));
                        }
                    }
                }
            }
        }
        if let Some(io_id) = resolve_io_id_ext(vm, f) {
            return (vm as *const Vm as usize, io_id.0, vm.heap.slot_gen(io_id));
        }
    }
    if let Some(&gid) = vm.stashes.get(&(SymId::MAIN, SymId::STDOUT)) {
        return (vm as *const Vm as usize, gid.0, vm.heap.slot_gen(gid));
    }
    if let Some(io_id) = vm.selected_fh.or_else(|| vm.get_std_io(SymId::STDOUT)) {
        return (vm as *const Vm as usize, io_id.0, vm.heap.slot_gen(io_id));
    }
    (vm as *const Vm as usize, 0, 0)
}

#[inline(never)]
fn ensure_default_formfeed_init(vm: &mut Vm) {
    let formfeed_sym = vm.interner.intern("^L");
    if !vm.stashes.contains_key(&(SymId::MAIN, formfeed_sym)) {
        let ff_init = vm.heap.alloc_str("\x0c".to_owned());
        vm.set_global_scalar(SymId::MAIN, formfeed_sym, ff_init);
        vm.heap.release(ff_init);
    }
}

#[inline(never)]
fn save_selected_fh_format_state(vm: &mut Vm) -> (usize, u32, u32) {
    ensure_default_formfeed_init(vm);
    let fh_key = resolve_fh_format_key(vm, None);
    let tilde = vm.interner.intern("~");
    let caret = vm.interner.intern("^");
    let eq_sym = vm.interner.intern("=");
    let minus_sym = vm.interner.intern("-");
    let pct_sym = vm.interner.intern("%");
    let fmt_v = vm.get_global_scalar(SymId::MAIN, tilde);
    let top_v = vm.get_global_scalar(SymId::MAIN, caret);
    let lpp_v = vm.get_global_scalar(SymId::MAIN, eq_sym);
    let minus_v = vm.get_global_scalar(SymId::MAIN, minus_sym);
    let pct_v = vm.get_global_scalar(SymId::MAIN, pct_sym);
    let fmt_name = if fmt_v.is_defined(&vm.heap) {
        Some(fmt_v.to_perl_string(&vm.heap, &vm.interner).into_owned())
    } else {
        None
    };
    let top_name = if top_v.is_defined(&vm.heap) {
        Some(top_v.to_perl_string(&vm.heap, &vm.interner).into_owned())
    } else {
        None
    };
    let lines_per_page = if lpp_v.is_defined(&vm.heap) {
        Some(lpp_v.to_i64(&vm.heap))
    } else {
        None
    };
    let lines_left_v = if minus_v.is_defined(&vm.heap) {
        Some(minus_v.to_i64(&vm.heap))
    } else {
        None
    };
    let page_num_v = if pct_v.is_defined(&vm.heap) {
        Some(pct_v.to_i64(&vm.heap))
    } else {
        None
    };
    let map = vm.ext_state_mut::<HashMap<(usize, u32, u32), FhFormatState>>(EXT_PER_FH_WRITE_STATE);
    let entry = map.entry(fh_key).or_insert(FhFormatState {
        lines_left: 0,
        page_num: 0,
        initialized: false,
        fmt_name: None,
        top_name: None,
        lines_per_page: None,
    });
    entry.fmt_name = fmt_name;
    entry.top_name = top_name;
    entry.lines_per_page = lines_per_page;
    if let Some(ll) = lines_left_v {
        entry.lines_left = ll;
    }
    if let Some(pn) = page_num_v {
        entry.page_num = pn;
    }
    fh_key
}

#[inline(never)]
fn load_selected_fh_format_state(vm: &mut Vm, old_key: (usize, u32, u32)) {
    let new_key = resolve_fh_format_key(vm, None);
    if new_key == old_key {
        return;
    }
    let fh_short_name = vm
        .selected_fh_ret
        .and_then(|f| extract_write_glob_name(vm, f))
        .map(|s| s.strip_prefix("main::").unwrap_or(&s).to_owned())
        .unwrap_or_else(|| "STDOUT".to_owned());
    let default_top_name = format!("{}_TOP", fh_short_name);
    let saved = vm
        .ext_state::<HashMap<(usize, u32, u32), FhFormatState>>(EXT_PER_FH_WRITE_STATE)
        .and_then(|m| m.get(&new_key).cloned());
    let tilde = vm.interner.intern("~");
    let caret = vm.interner.intern("^");
    let eq_sym = vm.interner.intern("=");
    let minus_sym = vm.interner.intern("-");
    let pct_sym = vm.interner.intern("%");
    let (fmt_s, top_s, lpp, lines_left, page_num) = match saved {
        Some(st) => (
            st.fmt_name.unwrap_or(fh_short_name),
            st.top_name.unwrap_or(default_top_name),
            st.lines_per_page.unwrap_or(60),
            st.lines_left,
            st.page_num,
        ),
        None => (fh_short_name, default_top_name, 60, 0, 0),
    };
    let fv = vm.heap.alloc_str(fmt_s);
    vm.set_global_scalar(SymId::MAIN, tilde, fv);
    vm.heap.release(fv);
    let tv = vm.heap.alloc_str(top_s);
    vm.set_global_scalar(SymId::MAIN, caret, tv);
    vm.heap.release(tv);
    let ev = Value::from_i64(lpp, &mut vm.heap);
    vm.set_global_scalar(SymId::MAIN, eq_sym, ev);
    vm.heap.release(ev);
    let mv = Value::from_i64(lines_left, &mut vm.heap);
    vm.set_global_scalar(SymId::MAIN, minus_sym, mv);
    vm.heap.release(mv);
    let pv = Value::from_i64(page_num, &mut vm.heap);
    vm.set_global_scalar(SymId::MAIN, pct_sym, pv);
    vm.heap.release(pv);
}

#[inline(never)]
fn extract_write_glob_name(vm: &Vm, v: Value) -> Option<String> {
    if let Some((b, l)) = v.as_small_str() {
        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
        let s_clean = s.strip_prefix('*').unwrap_or(s);
        if !s_clean.is_empty() && !s_clean.starts_with("GLOB(") && !s_clean.starts_with("IO::") {
            return Some(s_clean.to_owned());
        }
        return None;
    }
    let id = v.as_heap()?;
    match vm.heap.get(id) {
        Some(HeapObj::Glob(g)) => Some(format!(
            "{}::{}",
            vm.interner.resolve(g.package),
            vm.interner.resolve(g.name)
        )),
        Some(HeapObj::Str(s)) => {
            let s_clean = s.strip_prefix('*').unwrap_or(s);
            if !s_clean.is_empty() && !s_clean.starts_with("GLOB(") && !s_clean.starts_with("IO::") {
                Some(s_clean.to_owned())
            } else {
                None
            }
        }
        Some(HeapObj::Ref(tid) | HeapObj::WeakRef(tid, _)) => match vm.heap.get(*tid) {
            Some(HeapObj::Glob(g)) => Some(format!(
                "{}::{}",
                vm.interner.resolve(g.package),
                vm.interner.resolve(g.name)
            )),
            Some(HeapObj::ScalarCell(inner)) => extract_write_glob_name(vm, *inner),
            _ => None,
        },
        Some(HeapObj::ScalarCell(inner)) => extract_write_glob_name(vm, *inner),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn lookup_format_closure(vm: &Vm, pkg: SymId, sym: SymId, cur_pkg: SymId, qualified: bool) -> Option<Value> {
    let pkgs: &[SymId] = if qualified {
        &[pkg]
    } else {
        &[pkg, cur_pkg, SymId::MAIN]
    };
    for &p in pkgs {
        if let Some(&gid) = vm.stashes.get(&(p, sym)) {
            if let Some(HeapObj::Glob(g)) = vm.heap.get(gid) {
                if let Some(fid) = g.format {
                    match vm.heap.get(fid) {
                        Some(HeapObj::Closure { .. }) => return Some(Value::from_heap(fid)),
                        Some(HeapObj::ScalarCell(inner))
                            if inner.as_heap().is_some_and(|cid| {
                                matches!(vm.heap.get(cid), Some(HeapObj::Closure { .. }))
                            }) =>
                        {
                            return Some(*inner);
                        }
                        _ => {}
                    }
                }
            }
        }
        if let Some(&cl) = vm.formats.get(&(p, sym)) {
            return Some(cl);
        }
    }
    None
}

#[cold]
#[inline(never)]
fn builtin_write(vm: &mut Vm, args: &[Value], fh_val: Option<Value>) -> VmResult<Value> {
    let fh_arg = fh_val.or_else(|| args.first().copied());
    let eff_fh = fh_arg.or(vm.selected_fh_ret);
    let fh_glob_name = eff_fh.and_then(|f| extract_write_glob_name(vm, f));
    let fh_short_name = fh_glob_name
        .as_deref()
        .map(|s| s.strip_prefix("main::").unwrap_or(s).to_owned())
        .unwrap_or_else(|| "STDOUT".to_owned());
    let default_top_name = format!("{}_TOP", fh_short_name);

    let fh_key = resolve_fh_format_key(vm, fh_arg);
    let selected_key = resolve_fh_format_key(vm, None);
    let is_selected_fh = fh_arg.is_none() || fh_key == selected_key;
    let saved_state = vm
        .ext_state::<HashMap<(usize, u32, u32), FhFormatState>>(EXT_PER_FH_WRITE_STATE)
        .and_then(|m| m.get(&fh_key).cloned());

    let fmt_name = if !is_selected_fh {
        if let Some(ref st) = saved_state {
            if let Some(ref sf) = st.fmt_name {
                sf.clone()
            } else if let Some(ref gname) = fh_glob_name {
                gname.clone()
            } else {
                fh_short_name.clone()
            }
        } else if let Some(ref gname) = fh_glob_name {
            gname.clone()
        } else if let Some(fh) = fh_arg {
            let s = fh.to_perl_string(&vm.heap, &vm.interner).into_owned();
            let s_clean = s.strip_prefix('*').unwrap_or(&s);
            if !s_clean.is_empty() && !s_clean.starts_with("GLOB(") && !s_clean.starts_with("IO::") {
                s_clean.to_owned()
            } else {
                fh_short_name.clone()
            }
        } else {
            fh_short_name.clone()
        }
    } else {
        let tilde = vm.interner.intern("~");
        let v = vm.get_global_scalar(SymId::MAIN, tilde);
        if v.is_undef() {
            fh_short_name.clone()
        } else {
            let fn_s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
            let stale_auto = vm
                .ext_state::<Option<((usize, u32, u32), String)>>(EXT_LAST_AUTO_WRITE_FMT)
                .and_then(|o| o.as_ref())
                .is_some_and(|(k, name)| *k != selected_key && name == &fn_s);
            if (fn_s == "STDOUT" || stale_auto) && fh_short_name != fn_s {
                let (sp, ss) = split_pkg_sym(vm, &fn_s);
                let (fp, fs) = split_pkg_sym(vm, &fh_short_name);
                if (stale_auto
                    || lookup_format_closure(
                        vm,
                        sp,
                        ss,
                        vm.current_package(),
                        fn_s.contains("::") || fn_s.contains('\''),
                    )
                    .is_none())
                    && lookup_format_closure(
                        vm,
                        fp,
                        fs,
                        vm.current_package(),
                        fh_short_name.contains("::") || fh_short_name.contains('\''),
                    )
                    .is_some()
                {
                    let nv = vm.heap.alloc_str(fh_short_name.clone());
                    vm.set_global_scalar(SymId::MAIN, tilde, nv);
                    vm.heap.release(nv);
                    *vm.ext_state_mut::<Option<((usize, u32, u32), String)>>(EXT_LAST_AUTO_WRITE_FMT) =
                        Some((selected_key, fh_short_name.clone()));
                    fh_short_name.clone()
                } else if stale_auto {
                    let nv = vm.heap.alloc_str(fh_short_name.clone());
                    vm.set_global_scalar(SymId::MAIN, tilde, nv);
                    vm.heap.release(nv);
                    *vm.ext_state_mut::<Option<((usize, u32, u32), String)>>(EXT_LAST_AUTO_WRITE_FMT) =
                        Some((selected_key, fh_short_name.clone()));
                    fh_short_name.clone()
                } else {
                    fn_s
                }
            } else {
                fn_s
            }
        }
    };

    let cur_pkg = vm.current_package();
    let caret = vm.interner.intern("^");
    let (top_name, is_default_top) = if !is_selected_fh {
        if let Some(ref st) = saved_state {
            if let Some(ref tn) = st.top_name {
                if tn.is_empty() {
                    return Err("Undefined top format \"\"".to_owned());
                }
                let is_def = *tn == default_top_name || *tn == "STDOUT_TOP";
                (tn.clone(), is_def)
            } else {
                (default_top_name.clone(), true)
            }
        } else {
            (default_top_name.clone(), true)
        }
    } else {
        let top_v = vm.get_global_scalar(SymId::MAIN, caret);
        if top_v.is_undef() {
            let nv = vm.heap.alloc_str(default_top_name.clone());
            vm.set_global_scalar(SymId::MAIN, caret, nv);
            vm.heap.release(nv);
            *vm.ext_state_mut::<Option<((usize, u32, u32), String)>>(EXT_LAST_AUTO_WRITE_TOP) =
                Some((selected_key, default_top_name.clone()));
            (default_top_name.clone(), true)
        } else {
            let tn = top_v.to_perl_string(&vm.heap, &vm.interner).into_owned();
            if tn.is_empty() {
                return Err("Undefined top format \"\"".to_owned());
            }
            let stale_top = vm
                .ext_state::<Option<((usize, u32, u32), String)>>(EXT_LAST_AUTO_WRITE_TOP)
                .and_then(|o| o.as_ref())
                .is_some_and(|(k, name)| *k != selected_key && name == &tn);
            if (tn.ends_with("_TOP") || stale_top) && tn != default_top_name {
                let (tp, ts) = split_pkg_sym(vm, &tn);
                if stale_top
                    || lookup_format_closure(
                        vm,
                        tp,
                        ts,
                        cur_pkg,
                        tn.contains("::") || tn.contains('\''),
                    )
                    .is_none()
                {
                    let nv = vm.heap.alloc_str(default_top_name.clone());
                    vm.set_global_scalar(SymId::MAIN, caret, nv);
                    vm.heap.release(nv);
                    *vm.ext_state_mut::<Option<((usize, u32, u32), String)>>(EXT_LAST_AUTO_WRITE_TOP) =
                        Some((selected_key, default_top_name.clone()));
                    (default_top_name.clone(), true)
                } else {
                    (tn, false)
                }
            } else {
                let is_def = tn == default_top_name;
                (tn, is_def)
            }
        }
    };

    let (tpkg, tsym) = split_pkg_sym(vm, &top_name);
    let top_closure_opt = lookup_format_closure(
        vm,
        tpkg,
        tsym,
        cur_pkg,
        top_name.contains("::") || top_name.contains('\''),
    );
    if top_closure_opt.is_none() && !is_default_top {
        return Err(vm.err_at(&format!("Undefined top format \"{}\" called", top_name)));
    }

    let (pkg, sym) = split_pkg_sym(vm, &fmt_name);
    let closure_opt = lookup_format_closure(
        vm,
        pkg,
        sym,
        cur_pkg,
        fmt_name.contains("::") || fmt_name.contains('\''),
    );
    let Some(closure) = closure_opt else {
        return Err(vm.err_at(&format!("Undefined format \"{}\" called", fmt_name)));
    };

    let eq_sym = vm.interner.intern("=");
    let minus_sym = vm.interner.intern("-");
    let pct_sym = vm.interner.intern("%");
    let formfeed_sym = vm.interner.intern("^L");
    let acc_sym = vm.interner.intern("^A");
    ensure_default_formfeed_init(vm);
    let lpp_v = vm.get_global_scalar(SymId::MAIN, eq_sym);
    let lines_per_page = if !is_selected_fh {
        saved_state
            .as_ref()
            .and_then(|st| st.lines_per_page)
            .filter(|&n| n > 0)
            .unwrap_or(60)
    } else if lpp_v.is_defined(&vm.heap) {
        let n = lpp_v.to_i64(&vm.heap);
        if n > 0 { n } else { 60 }
    } else {
        60
    };

    let cur_minus_v = vm.get_global_scalar(SymId::MAIN, minus_sym);
    let cur_pct_v = vm.get_global_scalar(SymId::MAIN, pct_sym);
    let state = saved_state.unwrap_or(FhFormatState {
        lines_left: 0,
        page_num: 0,
        initialized: false,
        fmt_name: None,
        top_name: None,
        lines_per_page: None,
    });
    let mut lines_left = if !state.initialized {
        if is_selected_fh && cur_minus_v.is_defined(&vm.heap) {
            cur_minus_v.to_i64(&vm.heap)
        } else {
            0
        }
    } else if is_selected_fh && cur_minus_v.is_defined(&vm.heap) {
        cur_minus_v.to_i64(&vm.heap)
    } else {
        state.lines_left
    };
    let mut page_num = if is_selected_fh && cur_pct_v.is_defined(&vm.heap) {
        cur_pct_v.to_i64(&vm.heap)
    } else {
        state.page_num
    };

    let pre_acc_v = vm.get_global_scalar(SymId::MAIN, acc_sym);
    let pre_acc = if pre_acc_v.is_defined(&vm.heap) {
        pre_acc_v.to_perl_string(&vm.heap, &vm.interner).into_owned()
    } else {
        String::new()
    };

    // Perl 5 runs `format` as a pseudo-closure sharing the enclosing scope's live pad slots.
    // When `for $lex (...)` temporarily replaces a captured lexical cell via `ForeachIter` + `NewCell`,
    // rebind that upvalue slot for the duration of the format call so `write()` sees the loop value.
    let mut swapped_fmt_upvals: Vec<(GcId, usize, GcId, GcId)> = Vec::new();
    if let Some(clo_id) = closure.as_heap() {
        let fmt_fid_opt = match vm.heap.get(clo_id) {
            Some(HeapObj::Closure { func_id, upvalues, .. }) if !upvalues.is_empty() => Some(*func_id),
            _ => None,
        };
        if let Some(fmt_fid) = fmt_fid_opt {
            let has_local_cell = vm
                .subs
                .get(fmt_fid as usize)
                .is_some_and(|s| s.upvalues.iter().any(|u| u.is_local && u.is_cell));
            if has_local_cell {
                if let Some(parent_fidx) = vm.frames.iter().rposition(|f| {
                    vm.subs
                        .get(f.func_id as usize)
                        .is_some_and(|s| s.sub_protos.contains(&fmt_fid))
                }) {
                    let parent_fid = vm.frames[parent_fidx].func_id as usize;
                    let parent_base = vm.frames[parent_fidx].base_reg;
                    let parent_ip = vm.frames[parent_fidx].ip;
                    let mut replacements: Vec<(usize, GcId, GcId)> = Vec::new();
                    if let (Some(fmt_sub), Some(parent_sub), Some(HeapObj::Closure { upvalues, .. })) = (
                        vm.subs.get(fmt_fid as usize),
                        vm.subs.get(parent_fid),
                        vm.heap.get(clo_id),
                    ) {
                        for (ui, desc) in fmt_sub.upvalues.iter().enumerate() {
                            if !desc.is_local || !desc.is_cell {
                                continue;
                            }
                            let Some(&cur_uv) = upvalues.get(ui) else {
                                continue;
                            };
                            let Some(live_id) = vm.reg_at(parent_base + desc.index as usize).as_heap() else {
                                continue;
                            };
                            if live_id == cur_uv {
                                continue;
                            }
                            if !matches!(vm.heap.get(cur_uv), Some(HeapObj::ScalarCell(_)))
                                || !matches!(vm.heap.get(live_id), Some(HeapObj::ScalarCell(_)))
                            {
                                continue;
                            }
                            let in_foreach_alias = parent_sub.ops.iter().enumerate().any(|(fi, op)| {
                                if let crate::bytecode::Op::ForeachIter { item_dst, end_target, .. } = *op {
                                    fi < parent_ip
                                        && parent_ip < end_target as usize
                                        && fi + 1 < parent_sub.ops.len()
                                        && matches!(
                                            parent_sub.ops[fi + 1],
                                            crate::bytecode::Op::NewCell { dst, init } if dst == desc.index && init == item_dst
                                        )
                                } else {
                                    false
                                }
                            });
                            if in_foreach_alias {
                                replacements.push((ui, cur_uv, live_id));
                            }
                        }
                    }
                    for (ui, old_id, new_id) in replacements {
                        vm.heap.retain_id(new_id);
                        if let Some(HeapObj::Closure { upvalues, .. }) = vm.heap.get_mut(clo_id) {
                            upvalues[ui] = new_id;
                        }
                        swapped_fmt_upvals.push((clo_id, ui, old_id, new_id));
                    }
                }
            }
        }
    }
    let rendered_res = vm.call_value(closure, Vec::new(), Context::Scalar);
    for (clo_id, ui, old_id, new_id) in swapped_fmt_upvals {
        if let Some(HeapObj::Closure { upvalues, .. }) = vm.heap.get_mut(clo_id) {
            if let Some(slot) = upvalues.get_mut(ui) {
                *slot = old_id;
            }
        }
        vm.heap.release_id(new_id);
    }
    let rendered = rendered_res?;
    if rendered.is_undef() {
        return Ok(Value::FALSE);
    }
    let body_str = rendered.to_perl_string(&vm.heap, &vm.interner).into_owned();
    vm.heap.release(rendered);
    let full_body = if pre_acc.is_empty() {
        body_str
    } else {
        format!("{}{}", pre_acc, body_str)
    };
    let empty_acc = vm.heap.alloc_str(String::new());
    vm.set_global_scalar(SymId::MAIN, acc_sym, empty_acc);
    vm.heap.release(empty_acc);

    let print_fh = fh_arg.or(vm.selected_fh_ret);
    let mut remaining: &str = &full_body;
    let mut todo_lines = remaining.bytes().filter(|&b| b == b'\n').count() as i64;
    let mut did_top = false;
    while lines_left < todo_lines {
        let Some(top_closure) = top_closure_opt else {
            lines_left = lines_per_page;
            if vm.get_global_scalar(SymId::MAIN, pct_sym).is_undef() {
                let pv = Value::from_i64(page_num, &mut vm.heap);
                vm.set_global_scalar(SymId::MAIN, pct_sym, pv);
                vm.heap.release(pv);
            }
            break;
        };
        if did_top {
            if lines_left <= 0 {
                break;
            }
            let mut split_idx = 0usize;
            let mut rem_n = lines_left;
            for (idx, b) in remaining.bytes().enumerate() {
                if b == b'\n' {
                    rem_n -= 1;
                    if rem_n == 0 {
                        split_idx = idx + 1;
                        break;
                    }
                }
            }
            if split_idx > 0 {
                let chunk_val = vm.heap.alloc_str(remaining[..split_idx].to_owned());
                let pr = call_builtin(vm, BuiltinId::Print, vec![chunk_val], print_fh, Context::Scalar);
                vm.heap.release(chunk_val);
                pr?;
                remaining = &remaining[split_idx..];
                todo_lines -= lines_left;
            }
        }
        if lines_left >= 0 && page_num > 0 {
            let ff_v = vm.get_global_scalar(SymId::MAIN, formfeed_sym);
            let ff_str = if ff_v.is_defined(&vm.heap) {
                ff_v.to_perl_string(&vm.heap, &vm.interner).into_owned()
            } else {
                "\x0c".to_owned()
            };
            if !ff_str.is_empty() {
                let ff_val = vm.heap.alloc_str(ff_str);
                let pr = call_builtin(vm, BuiltinId::Print, vec![ff_val], print_fh, Context::Scalar);
                vm.heap.release(ff_val);
                pr?;
            }
        }
        lines_left = lines_per_page;
        page_num += 1;
        if is_selected_fh {
            let mv = Value::from_i64(lines_left, &mut vm.heap);
            vm.set_global_scalar(SymId::MAIN, minus_sym, mv);
            vm.heap.release(mv);
            let pv = Value::from_i64(page_num, &mut vm.heap);
            vm.set_global_scalar(SymId::MAIN, pct_sym, pv);
            vm.heap.release(pv);
        }
        did_top = true;
        let top_rendered = vm.call_value(top_closure, Vec::new(), Context::Scalar)?;
        let top_str = top_rendered.to_perl_string(&vm.heap, &vm.interner).into_owned();
        vm.heap.release(top_rendered);
        let clear_acc = vm.heap.alloc_str(String::new());
        vm.set_global_scalar(SymId::MAIN, acc_sym, clear_acc);
        vm.heap.release(clear_acc);
        let top_lines = top_str.bytes().filter(|&b| b == b'\n').count() as i64;
        lines_left -= top_lines;
        if is_selected_fh {
            let mv = Value::from_i64(lines_left, &mut vm.heap);
            vm.set_global_scalar(SymId::MAIN, minus_sym, mv);
            vm.heap.release(mv);
        }
        if !top_str.is_empty() {
            let top_val = vm.heap.alloc_str(top_str);
            let pr = call_builtin(vm, BuiltinId::Print, vec![top_val], print_fh, Context::Scalar);
            vm.heap.release(top_val);
            pr?;
        }
    }
    lines_left -= todo_lines;

    let map = vm.ext_state_mut::<HashMap<(usize, u32, u32), FhFormatState>>(EXT_PER_FH_WRITE_STATE);
    let entry = map.entry(fh_key).or_insert(FhFormatState {
        lines_left,
        page_num,
        initialized: true,
        fmt_name: None,
        top_name: None,
        lines_per_page: None,
    });
    entry.lines_left = lines_left;
    entry.page_num = page_num;
    entry.initialized = true;
    if is_selected_fh {
        let mv = Value::from_i64(lines_left, &mut vm.heap);
        vm.set_global_scalar(SymId::MAIN, minus_sym, mv);
        vm.heap.release(mv);
    }

    let out_val = vm.heap.alloc_str(remaining.to_owned());
    let res = call_builtin(vm, BuiltinId::Print, vec![out_val], print_fh, Context::Scalar);
    vm.heap.release(out_val);
    res
}

#[cold]
#[inline(never)]
fn builtin_dbmopen(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 2 {
        set_os_errno(vm, 22);
        return Ok(Value::FALSE);
    }
    let anydbm_pkg = vm.interner.intern("AnyDBM_File");
    let has_anydbm_stash =
        vm.has_inc("AnyDBM_File.pm") && vm.get_global_array_opt(anydbm_pkg, SymId::ISA).is_some();
    if !has_anydbm_stash {
        if let Err(_) = crate::stdlib::require_module(vm, "AnyDBM_File") {
            return Err(vm.err_at("No dbm on this machine"));
        }
    }
    if let Some(v) = args.get(2) {
        if !v.is_defined(&vm.heap) {
            let warn_on = vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap);
            if warn_on {
                let msg = vm.err_at("Use of uninitialized value in dbmopen");
                let _ = vm.emit_runtime_warning(msg);
            }
        }
    }
    if vm.taint_mode != 0 {
        check_taint_args(vm, &args[1..], "dependency in dbmopen")?;
    }
    vm.ensure_dbm_tie_registered();
    let Some(TieTarget::Hash(hid)) = resolve_tie_target(vm, args[0], false)? else {
        set_os_errno(vm, 22);
        return Ok(Value::FALSE);
    };
    if vm.is_readonly(hid) || vm.is_hash_restricted(hid) || vm.is_named_capture_hash(hid) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let (dbname, name_t) = arg_to_pathname_tainted(vm, args[1])?;
    let (mode, mode_t) = match args.get(2) {
        Some(&v) if !v.is_undef() => {
            let (f, t) = arg_to_f64_tainted(vm, v)?;
            let m = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                f as i64 as u32
            } else {
                v.to_i64(&vm.heap) as u32
            };
            (Some(m), t)
        }
        _ => (None, false),
    };
    if vm.taint_mode != 0 && (name_t || mode_t) {
        vm.check_taint_op("dependency in dbmopen")?;
    }
    let db = match vm.sysops.dbm_open(&dbname, mode) {
        Ok(d) => d,
        Err(e) => {
            set_os_errno(vm, e.errno());
            return Ok(Value::FALSE);
        }
    };
    let pkg = vm.interner.intern("PerlRS::DBM");
    let obj_id = vm.heap.alloc_hash_box();
    vm.heap.set_blessed(obj_id, Some(pkg));
    vm.dbm_stores.insert(obj_id, db);
    let ref_id = vm.heap.alloc(HeapObj::Ref(obj_id));
    let obj_val = Value::from_heap(ref_id);
    if let Some(old) = vm.tied_hashes.insert_live(hid, obj_val, &vm.heap) {
        vm.heap.release(old);
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
pub fn dbm_tiehash(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if vm.taint_mode != 0 && args.len() > 1 {
        check_taint_args(vm, &args[1..], "dependency in dbmopen")?;
    }
    let (dbname, name_t) = match args.get(1) {
        Some(&v) => arg_to_pathname_tainted(vm, v)?,
        None => (String::new(), false),
    };
    let (mode, mode_t) = match args.get(2) {
        Some(&v) if !v.is_undef() => {
            let (f, t) = arg_to_f64_tainted(vm, v)?;
            let m = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                f as i64 as u32
            } else {
                v.to_i64(&vm.heap) as u32
            };
            (Some(m), t)
        }
        _ => (None, false),
    };
    if vm.taint_mode != 0 && (name_t || mode_t) {
        vm.check_taint_op("dependency in dbmopen")?;
    }
    let db = vm.sysops.dbm_open(&dbname, mode).map_err(|e| e.message)?;
    let pkg = vm.interner.intern("PerlRS::DBM");
    let obj_id = vm.heap.alloc_hash_box();
    vm.heap.set_blessed(obj_id, Some(pkg));
    vm.dbm_stores.insert(obj_id, db);
    let ref_id = vm.heap.alloc(HeapObj::Ref(obj_id));
    Ok(Value::from_heap(ref_id))
}

#[cold]
#[inline(never)]
pub fn dbm_fetch(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(oid) = args.first().and_then(|v| v.as_ref_target(&vm.heap).or_else(|| v.as_heap())) else {
        return Ok(Value::UNDEF);
    };
    let key = args.get(1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let val = vm.dbm_stores.get(&oid).and_then(|db| db.entries.get(&key).cloned());
    Ok(match val {
        Some(s) => {
            let sv = vm.heap.alloc_str(s);
            taint_fresh_str(vm, sv)
        }
        None => Value::UNDEF,
    })
}

#[cold]
#[inline(never)]
pub fn dbm_store(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(oid) = args.first().and_then(|v| v.as_ref_target(&vm.heap).or_else(|| v.as_heap())) else {
        return Ok(Value::UNDEF);
    };
    let key = args.get(1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let val = args.get(2).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    if let Some(db) = vm.dbm_stores.get_mut(&oid) {
        db.entries.insert(key, val.clone());
        let _ = vm.sysops.dbm_flush(db);
    }
    Ok(vm.heap.alloc_str(val))
}

#[cold]
#[inline(never)]
pub fn dbm_delete(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(oid) = args.first().and_then(|v| v.as_ref_target(&vm.heap).or_else(|| v.as_heap())) else {
        return Ok(Value::UNDEF);
    };
    let key = args.get(1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let prev = if let Some(db) = vm.dbm_stores.get_mut(&oid) {
        let p = db.entries.remove(&key);
        let _ = vm.sysops.dbm_flush(db);
        p
    } else {
        None
    };
    Ok(match prev {
        Some(s) => {
            let sv = vm.heap.alloc_str(s);
            taint_fresh_str(vm, sv)
        }
        None => Value::UNDEF,
    })
}

#[cold]
#[inline(never)]
pub fn dbm_exists(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(oid) = args.first().and_then(|v| v.as_ref_target(&vm.heap).or_else(|| v.as_heap())) else {
        return Ok(Value::FALSE);
    };
    let key = args.get(1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let ex = vm.dbm_stores.get(&oid).map(|db| db.entries.contains_key(&key)).unwrap_or(false);
    Ok(if ex { Value::ONE } else { Value::FALSE })
}

#[cold]
#[inline(never)]
pub fn dbm_firstkey(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(oid) = args.first().and_then(|v| v.as_ref_target(&vm.heap).or_else(|| v.as_heap())) else {
        return Ok(Value::UNDEF);
    };
    let keys: Vec<String> = vm
        .dbm_stores
        .get(&oid)
        .map(|db| db.entries.keys().cloned().collect())
        .unwrap_or_default();
    if let Some(first) = keys.first().cloned() {
        vm.dbm_iter_keys.insert(oid, (keys, 1));
        let sv = vm.heap.alloc_str(first);
        Ok(taint_fresh_str(vm, sv))
    } else {
        vm.dbm_iter_keys.remove(&oid);
        Ok(Value::UNDEF)
    }
}

#[cold]
#[inline(never)]
pub fn dbm_nextkey(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(oid) = args.first().and_then(|v| v.as_ref_target(&vm.heap).or_else(|| v.as_heap())) else {
        return Ok(Value::UNDEF);
    };
    let next = if let Some((keys, idx)) = vm.dbm_iter_keys.get_mut(&oid) {
        if *idx < keys.len() {
            let k = keys[*idx].clone();
            *idx += 1;
            Some(k)
        } else {
            None
        }
    } else {
        None
    };
    match next {
        Some(k) => {
            let sv = vm.heap.alloc_str(k);
            Ok(taint_fresh_str(vm, sv))
        }
        None => {
            vm.dbm_iter_keys.remove(&oid);
            Ok(Value::UNDEF)
        }
    }
}

#[cold]
#[inline(never)]
pub fn dbm_clear(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if let Some(oid) = args.first().and_then(|v| v.as_ref_target(&vm.heap).or_else(|| v.as_heap())) {
        if let Some(db) = vm.dbm_stores.get_mut(&oid) {
            db.entries.clear();
            let _ = vm.sysops.dbm_flush(db);
        }
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
pub fn dbm_untie(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if let Some(oid) = args.first().and_then(|v| v.as_ref_target(&vm.heap).or_else(|| v.as_heap())) {
        if let Some(db) = vm.dbm_stores.remove(&oid) {
            let _ = vm.sysops.dbm_flush(&db);
        }
        vm.dbm_iter_keys.remove(&oid);
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn is_fh_value(vm: &Vm, v: Value) -> bool {
    let Some(id) = v.as_heap() else {
        return false;
    };
    match vm.heap.get(id) {
        Some(HeapObj::Io(_) | HeapObj::Glob(_)) => true,
        Some(HeapObj::Ref(tid) | HeapObj::WeakRef(tid, _)) => {
            matches!(vm.heap.get(*tid), Some(HeapObj::Io(_) | HeapObj::Glob(_)))
        }
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn builtin_chown(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 3 {
        return Ok(Value::ZERO);
    }
    if vm.taint_mode != 0 {
        check_taint_args(vm, args, "dependency in chown")?;
    }
    let (uid_f, uid_t) = arg_to_f64_tainted(vm, args[0])?;
    let (gid_f, gid_t) = arg_to_f64_tainted(vm, args[1])?;
    if vm.taint_mode != 0 && (uid_t || gid_t) {
        vm.check_taint_op("dependency in chown")?;
    }
    let uid = if !vm.overloads.is_empty() && vm.is_overloaded(args[0]) {
        uid_f as i64 as i32
    } else {
        args[0].to_i64(&vm.heap) as i32
    };
    let gid = if !vm.overloads.is_empty() && vm.is_overloaded(args[1]) {
        gid_f as i64 as i32
    } else {
        args[1].to_i64(&vm.heap) as i32
    };
    let mut count = 0i64;
    for &p in &args[2..] {
        if is_fh_value(vm, p) {
            return Err(vm.err_at("The fchown function is unimplemented"));
        }
        let (path, pt) = arg_to_pathname_tainted(vm, p)?;
        if vm.taint_mode != 0 && pt {
            vm.check_taint_op("dependency in chown")?;
        }
        if check_embedded_nul(vm, "chown", "pathname", &path) {
            continue;
        }
        match vm.sysops.chown(uid, gid, Path::new(&path)) {
            Ok(()) => count += 1,
            Err(e) => set_os_errno(vm, e.errno()),
        }
    }
    Ok(Value::from_i64(count, &mut vm.heap))
}

#[cold]
#[inline(never)]
fn builtin_fcntl(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 2 {
        set_os_errno(vm, 22);
        return Ok(Value::UNDEF);
    }
    if vm.taint_mode != 0 {
        check_taint_args(vm, args, "dependency in fcntl")?;
    }
    let Some(io_id) = resolve_io_id_ext(vm, args[0]) else {
        set_os_errno(vm, 9);
        return Ok(Value::UNDEF);
    };
    let (cmd_f, cmd_t) = arg_to_f64_tainted(vm, args[1])?;
    if vm.taint_mode != 0 && cmd_t {
        vm.check_taint_op("dependency in fcntl")?;
    }
    let cmd = if !vm.overloads.is_empty() && vm.is_overloaded(args[1]) {
        cmd_f as i64 as i32
    } else {
        args[1].to_i64(&vm.heap) as i32
    };
    let fd_opt = match vm.heap.get(io_id) {
        Some(HeapObj::Io(io)) => io.fileno(),
        _ => None,
    };
    let Some(fd) = fd_opt else {
        set_os_errno(vm, 9);
        return Ok(Value::UNDEF);
    };
    if let Some(&arg2) = args.get(2) {
        let (cur, cur_owned) = read_lvalue_slot_maybe_tied(vm, arg2)?;
        let res = (|| -> VmResult<Value> {
            if vm.taint_mode != 0 && vm.is_value_tainted(cur) {
                vm.check_taint_op("dependency in fcntl")?;
            }
            if !vm.overloads.is_empty()
                && vm.is_overloaded(cur)
                && vm.find_overload(cur, "\"\"").is_none()
                && vm.find_overload(cur, "0+").is_some()
            {
                let (f, t) = arg_to_f64_tainted(vm, cur)?;
                if vm.taint_mode != 0 && t {
                    vm.check_taint_op("dependency in fcntl")?;
                }
                let iv = if f.is_finite() { f.trunc() as i64 as usize } else { 0 };
                return match vm.sysops.fcntl_int(fd, cmd, iv) {
                    Ok(0) => Ok(vm.heap.alloc_str("0 but true".to_owned())),
                    Ok(rc) => Ok(Value::from_i64(rc as i64, &mut vm.heap)),
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        Ok(Value::UNDEF)
                    }
                };
            }
            if (!arg2.is_heap() && !arg2.is_small_str() && !arg2.is_undef())
                || (!cur.is_heap() && !cur.is_small_str() && !cur.is_undef())
            {
                let iv = cur.to_i64(&vm.heap) as usize;
                return match vm.sysops.fcntl_int(fd, cmd, iv) {
                    Ok(0) => Ok(vm.heap.alloc_str("0 but true".to_owned())),
                    Ok(rc) => Ok(Value::from_i64(rc as i64, &mut vm.heap)),
                    Err(e) => {
                        set_os_errno(vm, e.errno());
                        Ok(Value::UNDEF)
                    }
                };
            }
            let (cur_s, cur_t) = arg_to_pathname_tainted(vm, cur)?;
            if vm.taint_mode != 0 && cur_t {
                vm.check_taint_op("dependency in fcntl")?;
            }
            let mut raw = perl_str_to_raw_bytes(&cur_s, false);
            let orig_len = raw.len();
            if raw.len() < 128 {
                raw.resize(128, 0);
            }
            match vm.sysops.fcntl_buf(fd, cmd, &mut raw) {
                Ok(rc) => {
                    if orig_len > 0 {
                        raw.truncate(orig_len);
                    }
                    let nv = vm.heap.alloc_str(raw_bytes_to_perl_str(&raw));
                    let wres = write_lvalue_slot_maybe_tied(vm, arg2, nv);
                    vm.heap.release(nv);
                    wres?;
                    if rc == 0 {
                        Ok(vm.heap.alloc_str("0 but true".to_owned()))
                    } else {
                        Ok(Value::from_i64(rc as i64, &mut vm.heap))
                    }
                }
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        })();
        if cur_owned {
            vm.heap.release(cur);
        }
        return res;
    }
    match vm.sysops.fcntl_int(fd, cmd, 0) {
        Ok(0) => Ok(vm.heap.alloc_str("0 but true".to_owned())),
        Ok(rc) => Ok(Value::from_i64(rc as i64, &mut vm.heap)),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::UNDEF)
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_truncate(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.len() < 2 {
        set_os_errno(vm, 22);
        return Ok(Value::FALSE);
    }
    if vm.taint_mode != 0 {
        check_taint_args(vm, args, "dependency in truncate")?;
    }
    let (raw_len_f, len_t) = arg_to_f64_tainted(vm, args[1])?;
    if vm.taint_mode != 0 && len_t {
        vm.check_taint_op("dependency in truncate")?;
    }
    let raw_len = if !vm.overloads.is_empty() && vm.is_overloaded(args[1]) {
        raw_len_f as i64
    } else {
        args[1].to_i64(&vm.heap)
    };
    if raw_len < 0 {
        set_os_errno(vm, 22);
        return Ok(Value::FALSE);
    }
    let len = raw_len;
    if let Some(io_id) = resolve_io_id_ext(vm, args[0]) {
        #[cfg_attr(not(all(unix, not(target_arch = "wasm32"))), allow(unused_mut, unused_variables))]
        let mut raw_fd_opt: Option<i32> = None;
        if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
            match &mut io.inner {
                IoInner::File(f) => {
                    return match f.set_len(len as u64) {
                        Ok(()) => Ok(Value::ONE),
                        Err(e) => {
                            set_os_errno(vm, e.raw_os_error().unwrap_or(5));
                            Ok(Value::FALSE)
                        }
                    };
                }
                #[cfg(all(unix, not(target_arch = "wasm32")))]
                IoInner::RawFd { fd, .. } => {
                    raw_fd_opt = Some(*fd);
                }
                _ => {}
            }
        }
        #[cfg(all(unix, not(target_arch = "wasm32")))]
        if let Some(fd) = raw_fd_opt {
            return match vm.sysops.ftruncate_fd(fd, len) {
                Ok(()) => Ok(Value::ONE),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::FALSE)
                }
            };
        }
    }
    if is_fh_value(vm, args[0]) {
        set_os_errno(vm, 9);
        return Ok(Value::FALSE);
    }
    let (path, pt) = arg_to_pathname_tainted(vm, args[0])?;
    if vm.taint_mode != 0 && pt {
        vm.check_taint_op("dependency in truncate")?;
    }
    match vm.sysops.truncate_path(Path::new(&path), len as u64) {
        Ok(()) => Ok(Value::ONE),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Ok(Value::FALSE)
        }
    }
}

#[cold]
#[inline(never)]
fn builtin_utime(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if args.is_empty() {
        return Ok(Value::ZERO);
    }
    if vm.taint_mode != 0 {
        check_taint_args(vm, args, "dependency in utime")?;
    }
    if args.len() < 3 {
        return Ok(Value::ZERO);
    }
    let (atime, mtime) = if args[0].is_undef() && args[1].is_undef() {
        (None, None)
    } else {
        let (a, at) = arg_to_f64_tainted(vm, args[0])?;
        let (m, mt) = arg_to_f64_tainted(vm, args[1])?;
        if vm.taint_mode != 0 && (at || mt) {
            vm.check_taint_op("dependency in utime")?;
        }
        (Some(a), Some(m))
    };
    let mut count = 0i64;
    for &p in &args[2..] {
        if is_fh_value(vm, p) {
            return Err(vm.err_at("The futimes function is unimplemented"));
        }
        let (path, pt) = arg_to_pathname_tainted(vm, p)?;
        if vm.taint_mode != 0 && pt {
            vm.check_taint_op("dependency in utime")?;
        }
        if check_embedded_nul(vm, "utime", "pathname", &path) {
            continue;
        }
        match vm.sysops.utime(atime, mtime, Path::new(&path)) {
            Ok(()) => count += 1,
            Err(e) => set_os_errno(vm, e.errno()),
        }
    }
    Ok(Value::from_i64(count, &mut vm.heap))
}

#[cold]
#[inline(never)]
fn builtin_readpipe(vm: &mut Vm, args: &[Value], ctx: Context) -> VmResult<Value> {
    let (cmd_v, cmd_owned) = read_arg0_or_underscore(vm, args)?;
    let cmd_res = (|| -> VmResult<String> {
        if vm.taint_mode != 0 {
            check_taint_env(vm)?;
            vm.require_untainted(cmd_v, "dependency in ``")?;
        }
        let (cmd, cmd_t) = arg_to_pathname_tainted(vm, cmd_v)?;
        if vm.taint_mode != 0 && cmd_t {
            vm.check_taint_op("dependency in ``")?;
        }
        Ok(cmd)
    })();
    if cmd_owned {
        vm.heap.release(cmd_v);
    }
    let cmd = cmd_res?;
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (cmd, ctx);
        set_os_errno(vm, 38);
        return Ok(Value::UNDEF);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        vm.heap.flush_all_io();
        let req = CommandSpawnRequest {
            program: if cfg!(windows) { "cmd".to_owned() } else { "/bin/sh".to_owned() },
            args: if cfg!(windows) {
                vec!["/C".to_owned(), cmd]
            } else {
                vec!["-c".to_owned(), cmd]
            },
            cwd: None,
            env_overrides: vm.perl_env_overrides(),
            stdin: StdioMode::Inherit,
            stdout: StdioMode::Piped,
            stderr: StdioMode::Inherit,
        };
        let mut child = match vm.sysops.command_spawn(req) {
            Ok(c) => c,
            Err(e) => {
                set_os_errno(vm, e.errno());
                return Ok(Value::UNDEF);
            }
        };
        let mut stdout_bytes = Vec::new();
        if let Some(mut stdout) = child.stdout.take() {
            use std::io::Read;
            let mut buf = [0u8; 4096];
            loop {
                match stdout.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        vm.check_str_budget(stdout_bytes.len().saturating_add(n))?;
                        stdout_bytes
                            .try_reserve(n)
                            .map_err(|_| "Out of memory during readpipe\n".to_owned())?;
                        stdout_bytes.extend_from_slice(&buf[..n]);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
        let raw_status: i32 = match child.wait() {
            Ok(st) => {
                #[cfg(unix)]
                {
                    st.into_raw()
                }
                #[cfg(not(unix))]
                {
                    st.code().unwrap_or(0) << 8
                }
            }
            Err(_) => 256,
        };
        let st_v = Value::from_i64(raw_status as i64, &mut vm.heap);
        vm.set_global_scalar(SymId::MAIN, SymId::CHILD_ERR, st_v);
        vm.heap.release(st_v);
        let text = raw_bytes_to_perl_str(&stdout_bytes);
        if ctx == Context::List {
            vm.list_buf.clear();
            for line in text.split_inclusive('\n') {
                let sv = vm.heap.alloc_str(line.to_owned());
                let sv = taint_fresh_str(vm, sv);
                vm.list_buf.push(sv);
            }
            vm.list_written = true;
            Ok(Value::from_i64(vm.list_buf.len() as i64, &mut vm.heap))
        } else {
            let sv = vm.heap.alloc_str(text);
            Ok(taint_fresh_str(vm, sv))
        }
    }
}

/// Packed Perl 5.34 `prototype("CORE::...")` table in one flat `&str` (no static pointer array).
/// Format: `\n`-separated records of `name\tproto`, where `proto == "\x01"` denotes `undef`.
const CORE_PROTOS: &str = concat!(
    "__FILE__\t\n__LINE__\t\n__PACKAGE__\t\n__DATA__\t\x01\n__END__\t\x01\n__SUB__\t\n",
    "AUTOLOAD\t\x01\nBEGIN\t\x01\nCHECK\t\x01\nDESTROY\t\x01\nEND\t\x01\nINIT\t\x01\nUNITCHECK\t\x01\n",
    "abs\t_\naccept\t**\nalarm\t_\nand\t\x01\natan2\t$$\nbind\t*$\nbinmode\t*;$\n",
    "bless\t$;$\nbreak\t\ncaller\t;$\ncatch\t\x01\nchdir\t;$\nchmod\t@\nchomp\t\x01\nchop\t\x01\n",
    "chown\t@\nchr\t_\nchroot\t_\nclose\t;*\nclosedir\t*\ncmp\t\x01\nconnect\t*$\n",
    "continue\t\ncos\t_\ncrypt\t$$\ndbmclose\t\\%\ndbmopen\t\\%$$\ndefault\t\x01\n",
    "defined\t\x01\ndelete\t\x01\ndie\t@\ndo\t\x01\ndump\t\neach\t\\[%@]\nelse\t\x01\n",
    "elsif\t\x01\nendgrent\t\nendhostent\t\nendnetent\t\nendprotoent\t\nendpwent\t\n",
    "endservent\t\neof\t;*\neq\t\x01\neval\t\x01\nevalbytes\t_\nexec\t\x01\n",
    "exists\t\x01\nexit\t;$\nexp\t_\nfc\t_\nfcntl\t*$$\nfileno\t*\nflock\t*$\n",
    "for\t\x01\nforeach\t\x01\nfork\t\nformat\t\x01\nformline\t$@\nge\t\x01\ngetc\t;*\n",
    "getgrent\t\ngetgrgid\t$\ngetgrnam\t$\ngethostbyaddr\t$$\ngethostbyname\t$\n",
    "gethostent\t\ngetlogin\t\ngetnetbyaddr\t$$\ngetnetbyname\t$\ngetnetent\t\n",
    "getpeername\t*\ngetpgrp\t;$\ngetppid\t\ngetpriority\t$$\ngetprotobyname\t$\n",
    "getprotobynumber\t$;\ngetprotoent\t\ngetpwent\t\ngetpwnam\t$\ngetpwuid\t$\n",
    "getservbyname\t$$\ngetservbyport\t$$\ngetservent\t\ngetsockname\t*\ngetsockopt\t*$$\n",
    "given\t\x01\nglob\t_;\ngmtime\t;$\ngoto\t\x01\ngrep\t\x01\ngt\t\x01\nhex\t_\n",
    "if\t\x01\nindex\t$$;$\nint\t_\nioctl\t*$$\nisa\t\x01\njoin\t$@\nkeys\t\\[%@]\nkill\t@\n",
    "last\t\x01\nlc\t_\nlcfirst\t_\nle\t\x01\nlength\t_\nlink\t$$\nlisten\t*$\n",
    "local\t\x01\nlocaltime\t;$\nlock\t\\[$@%&*]\nlog\t_\nlstat\t;*\nlt\t\x01\n",
    "m\t\x01\nmap\t\x01\nmkdir\t_;$\nmsgctl\t$$$\nmsgget\t$$\nmsgrcv\t$$$$$\n",
    "msgsnd\t$$$\nmy\t\x01\nne\t\x01\nnext\t\x01\nno\t\x01\nnot\t$;\noct\t_\n",
    "open\t*;$@\nopendir\t*$\nor\t\x01\nord\t_\nour\t\x01\npack\t$@\npackage\t\x01\n",
    "pipe\t**\npop\t;\\@\npos\t;\\[$*]\nprint\t\x01\nprintf\t\x01\nprototype\t_\n",
    "push\t\\@@\nq\t\x01\nqq\t\x01\nqr\t\x01\nquotemeta\t_\nqw\t\x01\nqx\t\x01\n",
    "rand\t;$\nread\t*\\$$;$\nreaddir\t*\nreadline\t;*\nreadlink\t_\nreadpipe\t_\n",
    "recv\t*\\$$$\nredo\t\x01\nref\t_\nrename\t$$\nrequire\t\x01\nreset\t;$\n",
    "return\t\x01\nreverse\t@\nrewinddir\t*\nrindex\t$$;$\nrmdir\t_\ns\t\x01\n",
    "say\t\x01\nscalar\t$\nseek\t*$$\nseekdir\t*$\nselect\t\x01\nsemctl\t$$$$\n",
    "semget\t$$$\nsemop\t$$\nsend\t*$$;$\nsetgrent\t\nsethostent\t$\nsetnetent\t$\n",
    "setpgrp\t;$$\nsetpriority\t$$$\nsetprotoent\t$\nsetpwent\t\nsetservent\t$\n",
    "setsockopt\t*$$$\nshift\t;\\@\nshmctl\t$$$\nshmget\t$$$\nshmread\t$$$$\n",
    "shmwrite\t$$$$\nshutdown\t*$\nsin\t_\nsleep\t;$\nsocket\t*$$$\nsocketpair\t**$$$\n",
    "sort\t\x01\nsplice\t\\@;$$@\nsplit\t\x01\nsprintf\t$@\nsqrt\t_\nsrand\t;$\n",
    "stat\t;*\nstate\t\x01\nstudy\t_\nsub\t\x01\nsubstr\t$$;$$\nsymlink\t$$\n",
    "syscall\t$@\nsysopen\t*$$;$\nsysread\t*\\$$;$\nsysseek\t*$$\nsystem\t\x01\n",
    "syswrite\t*$;$$\ntell\t;*\ntelldir\t*\ntie\t\\[$@%*]$@\ntied\t\\[$@%*]\ntime\t\n",
    "times\t\ntr\t\x01\ntruncate\t$$\ntry\t\x01\nuc\t_\nucfirst\t_\numask\t;$\nundef\t;\\[$@%&*]\n",
    "unless\t\x01\nunlink\t@\nunpack\t$_\nunshift\t\\@@\nuntie\t\\[$@%*]\nuntil\t\x01\n",
    "use\t\x01\nutime\t@\nvalues\t\\[%@]\nvec\t$$$\nwait\t\nwaitpid\t$$\nwantarray\t\n",
    "warn\t@\nwhen\t\x01\nwhile\t\x01\nwrite\t;*\nx\t\x01\nxor\t\x01\ny\t\x01"
);

#[cold]
#[inline(never)]
pub(crate) fn core_keyword_proto(kw: &str) -> Option<Option<&'static str>> {
    for line in CORE_PROTOS.split('\n') {
        if let Some((k, v)) = line.split_once('\t') {
            if k == kw {
                return if v == "\x01" {
                    Some(None)
                } else {
                    Some(Some(v))
                };
            }
        }
    }
    None
}

#[cold]
#[inline(never)]
pub fn is_autovivifiable_core_sub(kw: &str) -> bool {
    if core_keyword_proto(kw).is_none() {
        return false;
    }
    !matches!(
        kw,
        "__DATA__"
            | "__END__"
            | "AUTOLOAD"
            | "BEGIN"
            | "UNITCHECK"
            | "CORE"
            | "DESTROY"
            | "END"
            | "INIT"
            | "CHECK"
            | "and"
            | "catch"
            | "cmp"
            | "default"
            | "do"
            | "dump"
            | "else"
            | "elsif"
            | "eq"
            | "eval"
            | "for"
            | "foreach"
            | "format"
            | "ge"
            | "given"
            | "goto"
            | "grep"
            | "gt"
            | "if"
            | "isa"
            | "last"
            | "le"
            | "local"
            | "lt"
            | "m"
            | "map"
            | "my"
            | "ne"
            | "next"
            | "no"
            | "or"
            | "our"
            | "package"
            | "print"
            | "printf"
            | "q"
            | "qq"
            | "qr"
            | "qw"
            | "qx"
            | "redo"
            | "require"
            | "return"
            | "s"
            | "say"
            | "sort"
            | "state"
            | "sub"
            | "tr"
            | "try"
            | "unless"
            | "until"
            | "use"
            | "when"
            | "while"
            | "x"
            | "xor"
            | "y"
    )
}

#[cold]
#[inline(never)]
fn core_sub_op_desc(kw: &str) -> &str {
    match kw {
        "evalbytes" => "eval \"string\"",
        "join" => "join or string",
        "pos" => "match position",
        "prototype" => "subroutine prototype",
        "readline" => "<HANDLE>",
        "readpipe" => "quoted execution (``, qx)",
        "reset" => "symbol reset",
        "ref" => "reference-type operator",
        "undef" => "undef operator",
        _ => kw,
    }
}

#[inline(never)]
fn autovivify_fh_cell_if_undef(vm: &mut Vm, fh_arg: Value) -> VmResult<Option<Value>> {
    if fh_arg.is_undef() {
        if let Some(slot) = resolve_caller_fh_var_slot(vm, 0) {
            let mut io = IoObj::from_in_memory_read(Vec::new());
            io.inner = IoInner::Closed;
            let io_id = vm.heap.alloc_io(io);
            let rv = alloc_anon_glob_ref_at(vm, io_id, Some(0));
            vm.heap.retain(rv);
            store_caller_fh_var_slot(vm, slot, rv);
            vm.heap.release_id(io_id);
            return Ok(Some(rv));
        }
        return Ok(None);
    }
    let Some(id) = fh_arg.as_heap() else {
        return Ok(None);
    };
    match vm.heap.get(id) {
        Some(HeapObj::ScalarCell(inner)) if inner.is_undef() => {
            if vm.is_readonly(id) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            let mut io = IoObj::from_in_memory_read(Vec::new());
            io.inner = IoInner::Closed;
            let io_id = vm.heap.alloc_io(io);
            let rv = alloc_anon_glob_ref_at(vm, io_id, Some(0));
            vm.heap.cell_set(id, rv);
            vm.heap.release_id(io_id);
            Ok(Some(rv))
        }
        Some(HeapObj::LvalueElem { .. }) => {
            let cur = read_lvalue_slot(vm, fh_arg);
            if cur.is_undef() {
                let mut io = IoObj::from_in_memory_read(Vec::new());
                io.inner = IoInner::Closed;
                let io_id = vm.heap.alloc_io(io);
                let rv = alloc_anon_glob_ref(vm, io_id);
                let res = write_lvalue_slot(vm, fh_arg, rv);
                vm.heap.release_id(io_id);
                if let Err(e) = res {
                    vm.heap.release(rv);
                    return Err(e);
                }
                return Ok(Some(rv));
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

#[cold]
#[inline(never)]
fn builtin_pos_val_sig(vm: &Vm, v: Value) -> u64 {
    if let Some(id) = v.as_heap() {
        let slen = match vm.heap.get(id) {
            Some(HeapObj::Str(s)) => s.len(),
            _ => 0,
        };
        let g = vm.heap.slot_gen(id) as u64;
        ((g & 0xFFFF_FFFF) << 32) ^ (id.0 as u64) ^ ((slen as u64) << 48)
    } else {
        v.to_bits()
    }
}

#[cold]
#[inline(never)]
fn builtin_pos_cold(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let cid = if let Some(&a0) = args.first() {
        if let Some(id) = a0.as_heap() {
            match vm.heap.get(id) {
                Some(HeapObj::ScalarCell(_)) => id,
                Some(HeapObj::Glob(g)) => g.scalar.unwrap_or(vm.underscore_cell),
                Some(HeapObj::Ref(tid)) => match vm.heap.get(*tid) {
                    Some(HeapObj::ScalarCell(_)) => *tid,
                    Some(HeapObj::Glob(g)) => g.scalar.unwrap_or(vm.underscore_cell),
                    _ => vm.underscore_cell,
                },
                _ => vm.underscore_cell,
            }
        } else {
            vm.underscore_cell
        }
    } else {
        vm.underscore_cell
    };
    if vm.frames.last().is_some_and(|f| f.expect_lvalue) {
        vm.heap.retain_id(cid);
        let key = Value::from_small_str("\x00POS").unwrap_or(Value::UNDEF);
        let lv_id = vm.heap.alloc(HeapObj::LvalueElem {
            container: cid,
            key,
            is_hash: false,
        });
        let rv = vm.heap.alloc_ref(lv_id);
        vm.heap.release_id(lv_id);
        vm.has_lvalue_substr = true;
        return Ok(rv);
    }
    if is_builtin_ref_context(vm) {
        vm.heap.retain_id(cid);
        let key = Value::from_small_str("\x00POS").unwrap_or(Value::UNDEF);
        let lv_id = vm.heap.alloc(HeapObj::LvalueElem {
            container: cid,
            key,
            is_hash: false,
        });
        vm.has_lvalue_substr = true;
        return Ok(Value::from_heap(lv_id));
    }
    let pkey = crate::vm::PosKey::Cell(cid, vm.heap.slot_gen(cid));
    let cur = vm.heap.cell_get(cid);
    let sig = builtin_pos_val_sig(vm, cur);
    if let Some((bp, saved_sig)) = vm.pos_map.get_copied(&pkey) {
        if saved_sig == sig {
            let known_ascii = cur.as_heap().and_then(|sid| vm.heap.str_is_ascii(sid));
            let is_ref_val = cur.as_heap().is_some_and(|id| {
                matches!(vm.heap.get(id), Some(HeapObj::Ref(_) | HeapObj::WeakRef(_, _)))
            });
            if is_cur_bytes_mode(vm) || known_ascii == Some(true) || is_ref_val {
                return Ok(Value::from_i48_unchecked(bp as i64));
            }
            let s = cur.to_perl_string(&vm.heap, &vm.interner);
            let clamped = bp.min(s.len());
            let mut safe = clamped;
            while safe > 0 && !s.is_char_boundary(safe) {
                safe -= 1;
            }
            let cp = s[..safe].chars().count();
            return Ok(Value::from_i48_unchecked(cp as i64));
        }
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn check_core_sub_proto(vm: &Vm, kw: &str, proto: &str, args: &[Value]) -> VmResult<()> {
    let desc = core_sub_op_desc(kw);
    let p = if proto == "$_" { "$;$" } else { proto };
    let bytes = p.as_bytes();
    let mut i = 0usize;
    let mut min_args = 0usize;
    let mut max_args: Option<usize> = Some(0);
    let mut in_opt = false;
    let mut slot_idx = 0usize;
    let mut ref_checks: Vec<(usize, &[u8])> = Vec::new();
    while i < bytes.len() {
        match bytes[i] {
            b';' => {
                in_opt = true;
                i += 1;
            }
            b'@' => {
                max_args = None;
                i += 1;
            }
            b'_' => {
                if let Some(m) = max_args.as_mut() {
                    *m += 1;
                }
                slot_idx += 1;
                i += 1;
            }
            b'$' | b'*' => {
                if !in_opt {
                    min_args += 1;
                }
                if let Some(m) = max_args.as_mut() {
                    *m += 1;
                }
                slot_idx += 1;
                i += 1;
            }
            b'\\' => {
                if !in_opt {
                    min_args += 1;
                }
                if let Some(m) = max_args.as_mut() {
                    *m += 1;
                }
                let req_start = i + 1;
                let (allowed, next_i) = if req_start < bytes.len() && bytes[req_start] == b'[' {
                    let mut k = req_start + 1;
                    while k < bytes.len() && bytes[k] != b']' {
                        k += 1;
                    }
                    (&bytes[req_start + 1..k], (k + 1).min(bytes.len()))
                } else if req_start < bytes.len() {
                    (&bytes[req_start..req_start + 1], req_start + 1)
                } else {
                    (&[][..], bytes.len())
                };
                ref_checks.push((slot_idx, allowed));
                slot_idx += 1;
                i = next_i;
            }
            _ => {
                i += 1;
            }
        }
    }
    if args.len() < min_args {
        return Err(vm.err_at(&format!("Not enough arguments for {}", desc)));
    }
    if let Some(max_a) = max_args {
        if args.len() > max_a {
            return Err(vm.err_at(&format!("Too many arguments for {}", desc)));
        }
    }
    for (s_idx, allowed) in ref_checks {
        if let Some(&av) = args.get(s_idx) {
            let eff = vm.deref_lvalue_elem(av).deref_cell(&vm.heap);
            let ok = if let Some(tid) = eff.as_blessable_or_target(&vm.heap) {
                match vm.heap.get(tid) {
                    Some(HeapObj::Array(_)) => allowed.contains(&b'@'),
                    Some(HeapObj::Hash(_)) => allowed.contains(&b'%'),
                    Some(HeapObj::Closure { .. }) => allowed.contains(&b'&'),
                    Some(HeapObj::Glob(_)) => allowed.contains(&b'*'),
                    Some(HeapObj::Io(_)) => false,
                    Some(
                        HeapObj::ScalarCell(_)
                        | HeapObj::Str(_)
                        | HeapObj::Ref(_)
                        | HeapObj::WeakRef(_, _)
                        | HeapObj::DualVar(_)
                        | HeapObj::BigInt(_)
                        | HeapObj::Regex(_)
                        | HeapObj::LvalueElem { .. }
                        | HeapObj::LvalueSubstr { .. },
                    ) => allowed.contains(&b'$'),
                    None => false,
                }
            } else {
                false
            };
            if !ok {
                let msg = match allowed {
                    b"@" => format!("Type of arg {} to &CORE::{} must be array reference", s_idx + 1, kw),
                    b"%" => format!("Type of arg {} to &CORE::{} must be hash reference", s_idx + 1, kw),
                    b"$" | b"$*" => format!("Type of arg {} to &CORE::{} must be scalar reference", s_idx + 1, kw),
                    b"&" => format!("Type of arg {} to &CORE::{} must be code reference", s_idx + 1, kw),
                    b"*" => format!("Type of arg {} to &CORE::{} must be glob reference", s_idx + 1, kw),
                    b"%@" | b"@%" => format!("Type of arg {} to &CORE::{} must be hash or array reference", s_idx + 1, kw),
                    other => {
                        let s = std::str::from_utf8(other).unwrap_or("");
                        format!("Type of arg {} to &CORE::{} must be reference to one of [{}]", s_idx + 1, kw, s)
                    }
                };
                return Err(vm.err_at(&msg));
            }
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn core_sub_current_sub(vm: &mut Vm) -> Value {
    let Some(mut target_fidx) = vm.frames.len().checked_sub(1) else {
        return Value::UNDEF;
    };
    loop {
        let fid = vm.frames[target_fidx].func_id;
        let sn = vm.interner.resolve(vm.subs[fid as usize].name);
        if (sn == "__sort__" || sn == "__eval__" || sn == "__grep__" || sn == "__map__") && target_fidx > 0 {
            target_fidx -= 1;
            continue;
        }
        break;
    }
    let cur_fid = vm.frames[target_fidx].func_id;
    let sname_sym = vm.subs[cur_fid as usize].name;
    let sname = vm.interner.resolve(sname_sym);
    if cur_fid == 0 || sname == "main" {
        return Value::UNDEF;
    }
    if let Some(cid) = vm.frames[target_fidx].callee_id {
        if matches!(vm.heap.get(cid), Some(HeapObj::Closure { func_id, .. }) if *func_id == cur_fid) {
            vm.heap.retain_id(cid);
            return Value::from_heap(cid);
        }
    }
    let pkg = vm.subs[cur_fid as usize].package;
    if sname != "__anon__" && sname != "BEGIN" && sname != "UNITCHECK" {
        if let Some(ev) = vm.find_sub_in_pkg(pkg, sname_sym).filter(|v| {
            v.as_heap().is_some_and(|cid| {
                matches!(vm.heap.get(cid), Some(HeapObj::Closure { func_id, .. }) if *func_id == cur_fid)
            })
        }) {
            vm.heap.retain(ev);
            return ev;
        }
    }
    let upvalues = vm.frames[target_fidx].upvalues.clone();
    for &u in &upvalues {
        vm.heap.retain_id(u);
    }
    let cid = vm.heap.alloc(HeapObj::Closure {
        func_id: cur_fid,
        upvalues: crate::gc::CompactGcIds::from_vec(upvalues),
        package: vm.frames[target_fidx].package,
    });
    Value::from_heap(cid)
}

#[cold]
#[inline(never)]
fn core_sub_caller(vm: &mut Vm, args: &[Value], ctx: Context) -> VmResult<Value> {
    let has_expr = !args.is_empty();
    let depth = args
        .first()
        .map(|v| v.deref_cell(&vm.heap).to_i64(&vm.heap).max(0) as usize)
        .unwrap_or(0);
    let mut entries: Vec<(String, String, u32, String, bool, Context, Option<String>, Option<String>, Option<u32>)> = Vec::new();
    let mut ti = 0usize;
    for fi in 1..vm.frames.len() {
        while ti < vm.try_stack.len() && vm.try_stack[ti].frame_depth == fi {
            let tf = &vm.try_stack[ti];
            if tf.dst_reg == u16::MAX {
                ti += 1;
                continue;
            }
            let pf = &vm.frames[fi - 1];
            let psub = &vm.subs[pf.func_id as usize];
            let pkg = vm.interner.resolve(pf.package).to_owned();
            let mut file = vm.interner.resolve(psub.file).to_owned();
            for (pc, fname) in &psub.file_ranges {
                if (*pc as usize) <= tf.push_ip {
                    file = fname.clone();
                } else {
                    break;
                }
            }
            let hslot = psub
                .hint_ranges
                .iter()
                .rev()
                .find(|&&(pc, _)| (pc as usize) <= tf.push_ip)
                .map(|&(_, sl)| sl);
            entries.push((pkg, file, tf.line, "(eval)".to_owned(), false, tf.eval_ctx, None, None, hslot));
            ti += 1;
        }
        let callee = &vm.frames[fi];
        let caller = &vm.frames[fi - 1];
        let caller_sub = &vm.subs[caller.func_id as usize];
        let caller_ip = caller.ip.saturating_sub(1);
        let line = caller_sub.lines.get(caller_ip).copied().unwrap_or(0);
        let mut file = vm.interner.resolve(caller_sub.file).to_owned();
        for (pc, fname) in &caller_sub.file_ranges {
            if (*pc as usize) <= caller_ip {
                file = fname.clone();
            } else {
                break;
            }
        }
        let pkg = vm.interner.resolve(caller.package).to_owned();
        let callee_sub = &vm.subs[callee.func_id as usize];
        let sub_raw = vm.interner.resolve(callee_sub.name);
        let (sub_name, has_args, eval_text, is_req) = if callee.is_require {
            ("(eval)".to_owned(), false, callee.eval_text.clone(), Some("1".to_owned()))
        } else if callee.eval_text.is_some() {
            ("(eval)".to_owned(), false, callee.eval_text.clone(), None)
        } else if sub_raw == "__eval__" {
            ("(eval)".to_owned(), false, None, None)
        } else {
            let spkg = vm.interner.resolve(callee_sub.package);
            let full = if sub_raw == "__anon__" || sub_raw.is_empty() {
                format!("{}::__ANON__", spkg)
            } else if let Some(rest) = sub_raw.strip_prefix("__perlrs_lexsub_") {
                if let Some((_, tail)) = rest.split_once("::") {
                    tail.to_owned()
                } else {
                    sub_raw.to_owned()
                }
            } else {
                format!("{}::{}", spkg, sub_raw)
            };
            (full, true, None, None)
        };
        let hslot = caller_sub
            .hint_ranges
            .iter()
            .rev()
            .find(|&&(pc, _)| (pc as usize) <= caller_ip)
            .map(|&(_, sl)| sl);
        entries.push((pkg, file, line, sub_name, has_args, callee.call_ctx, eval_text, is_req, hslot));
    }
    let idx = match entries.len().checked_sub(1 + depth) {
        Some(i) => i,
        None => {
            if ctx == Context::List {
                for old in vm.list_buf.drain(..) {
                    vm.heap.release(old);
                }
                vm.list_written = true;
            }
            return Ok(Value::UNDEF);
        }
    };
    let (pkg, file, line, sub_name, has_args, want, eval_text, is_req, hslot) = entries.swap_remove(idx);
    if ctx != Context::List {
        return Ok(vm.heap.alloc_str(pkg));
    }
    for old in vm.list_buf.drain(..) {
        vm.heap.release(old);
    }
    let pv = vm.heap.alloc_str(pkg);
    let fv = vm.heap.alloc_str(file);
    let lv = Value::from_i48_unchecked(line as i64);
    if !has_expr {
        vm.list_buf.extend_from_slice(&[pv, fv, lv]);
        vm.list_written = true;
        return Ok(Value::from_i48_unchecked(3));
    }
    let sv = vm.heap.alloc_str(sub_name);
    let hv = if has_args { Value::ONE } else { Value::FALSE };
    let wv = match want {
        Context::List => Value::ONE,
        Context::Scalar => Value::FALSE,
        Context::Void => Value::UNDEF,
    };
    let ev = match eval_text {
        Some(s) => vm.heap.alloc_str(s),
        None => Value::UNDEF,
    };
    let rv = match is_req {
        Some(s) if !s.is_empty() => Value::ONE,
        Some(_) => Value::FALSE,
        None => Value::UNDEF,
    };
    let mut bitmask_str = String::new();
    let (h_bits, h_ref) = if let Some((bits, h_entries)) = hslot.and_then(|s| vm.hint_snapshots.get(s as usize)).cloned() {
        let mut map = crate::gc::PerlHash::new();
        let mut count = 0usize;
        for (k, v) in h_entries {
            if k == "__perlrs_warn_bits" {
                bitmask_str = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
                continue;
            }
            if k.starts_with("__perlrs_") {
                continue;
            }
            vm.heap.retain(v);
            map.insert(k, v);
            count += 1;
        }
        let href = if count == 0 {
            Value::UNDEF
        } else {
            vm.heap.alloc_hash_ref(map)
        };
        (bits, href)
    } else {
        (0i64, Value::UNDEF)
    };
    let bv = Value::from_i64(h_bits, &mut vm.heap);
    let bitmask_v = vm.heap.alloc_str(bitmask_str);
    vm.list_buf.extend_from_slice(&[pv, fv, lv, sv, hv, wv, ev, rv, bv, bitmask_v, h_ref]);
    vm.list_written = true;
    Ok(Value::from_i48_unchecked(11))
}

#[cold]
#[inline(never)]
fn core_sub_evalbytes(vm: &mut Vm, args: &[Value], ctx: Context) -> VmResult<Value> {
    let (raw_v, raw_owned) = if let Some(&a0) = args.first() {
        read_lvalue_arg_maybe_tied(vm, a0)?
    } else {
        read_underscore_maybe_tied(vm)?
    };
    let s_res = (|| -> VmResult<String> {
        if vm.taint_mode != 0 {
            vm.require_untainted(raw_v, "dependency in eval")?;
        }
        let (s, st) = arg_to_pathname_tainted(vm, raw_v)?;
        if vm.taint_mode != 0 && st {
            vm.check_taint_op("dependency in eval")?;
        }
        Ok(s)
    })();
    if raw_owned {
        vm.heap.release(raw_v);
    }
    let s = s_res?;
    if s.chars().any(|c| (c as u32) > 0xFF) {
        let err = vm.err_at("Wide character in evalbytes");
        let ev = vm.heap.alloc_str(err);
        vm.set_eval_err_val(ev);
        vm.heap.release(ev);
        if ctx == Context::List {
            for old in vm.list_buf.drain(..) {
                vm.heap.release(old);
            }
            vm.list_written = true;
        }
        return Ok(Value::UNDEF);
    }
    let raw_bytes = perl_str_to_raw_bytes(&s, false);
    // `evalbytes` always treats its source as raw bytes (Latin-1 code units 0..255),
    // ignoring outer `use utf8;` unless `use utf8;` is explicitly present inside the eval.
    let code = if raw_bytes.windows(8).any(|w| w == b"use utf8") {
        match String::from_utf8(raw_bytes.clone()) {
            Ok(utf8_s) => utf8_s,
            Err(_) => raw_bytes_to_perl_str(&raw_bytes),
        }
    } else {
        raw_bytes_to_perl_str(&raw_bytes)
    };
    let caller_hint_snap: Option<(i64, Vec<(String, Value)>)> = vm.frames.last().and_then(|frame| {
        let caller_sub = vm.subs.get(frame.func_id as usize)?;
        let caller_ip = frame.ip.saturating_sub(1);
        let hslot = caller_sub
            .hint_ranges
            .iter()
            .rev()
            .find(|&&(pc, _)| (pc as usize) <= caller_ip)
            .map(|&(_, sl)| sl)?;
        vm.hint_snapshots.get(hslot as usize).cloned()
    });
    let caller_strict_refs = (vm.caller_warnings_mask(0) & crate::bytecode::warn_flags::STRICT_REFS) != 0;
    let mut prefix = String::new();
    let snap_bits = caller_hint_snap.as_ref().map(|(b, _)| *b).unwrap_or(0);
    {
        let mut strict_parts: Vec<&'static str> = Vec::new();
        if (snap_bits & 0x0002) != 0 || caller_strict_refs {
            strict_parts.push("'refs'");
        }
        if (snap_bits & 0x0200) != 0 {
            strict_parts.push("'subs'");
        }
        if (snap_bits & 0x0400) != 0 {
            strict_parts.push("'vars'");
        }
        if !strict_parts.is_empty() {
            let next_seq = vm.eval_seq + 1;
            prefix.push_str(&format!(
                "use strict ({});\n#line 1 \"(eval {})\"\n",
                strict_parts.join(", "),
                next_seq
            ));
        }
    }
    let mut saved_hints: Option<((GcId, Value, bool), Option<GcId>)> = None;
    if let Some((bits, h_entries)) = caller_hint_snap {
        let h_sym = vm.interner.intern("^H");
        let saved_h_scalar = vm.save_global_scalar_for_scope(SymId::MAIN, h_sym);
        let h_gid = vm.get_or_create_glob(SymId::MAIN, h_sym);
        let new_hh_id = vm.heap.alloc_hash_box();
        for &(_, v) in &h_entries {
            vm.heap.retain(v);
        }
        if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(new_hh_id) {
            for (k, v) in h_entries {
                m.insert(k, v);
            }
        }
        let old_hh_id = if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(h_gid) {
            g.hash.replace(new_hh_id)
        } else {
            vm.heap.release_id(new_hh_id);
            None
        };
        for e in &mut vm.container_ic4 {
            e.1 = SymId::EMPTY;
        }
        let bits_v = Value::from_i64(bits & !0x0080_0000, &mut vm.heap);
        vm.set_global_scalar(SymId::MAIN, h_sym, bits_v);
        vm.heap.release(bits_v);
        saved_hints = Some((saved_h_scalar, old_hh_id));
    }
    let eff_code = if prefix.is_empty() {
        code
    } else {
        format!("{}{}", prefix, code)
    };
    let val = vm.eval_str_standalone(&eff_code, ctx);
    if let Some((saved_h_scalar, old_hh_id)) = saved_hints {
        let h_sym = vm.interner.intern("^H");
        vm.restore_global_scalar_for_scope(SymId::MAIN, h_sym, saved_h_scalar);
        let h_gid = vm.get_or_create_glob(SymId::MAIN, h_sym);
        let prev_temp = if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(h_gid) {
            std::mem::replace(&mut g.hash, old_hh_id)
        } else {
            if let Some(oid) = old_hh_id {
                vm.heap.release_id(oid);
            }
            None
        };
        if let Some(tid) = prev_temp {
            vm.heap.release_id(tid);
        }
        for e in &mut vm.container_ic4 {
            e.1 = SymId::EMPTY;
        }
    }
    Ok(val)
}

#[cold]
#[inline(never)]
fn core_sub_readline(vm: &mut Vm, args: &[Value], ctx: Context) -> VmResult<Value> {
    if let Some(&fh) = args.first() {
        let fh_eff = fh.deref_cell(&vm.heap);
        if !vm.overloads.is_empty() && vm.is_overloaded(fh_eff) {
            if let Some(h) = find_filetest_overload(vm, fh_eff, "<>") {
                if ctx == Context::List {
                    for old in vm.list_buf.drain(..) {
                        vm.heap.release(old);
                    }
                    vm.list_written = false;
                    vm.heap.retain(fh_eff);
                    let v = invoke_overload_handler_ctx(
                        vm,
                        fh_eff,
                        h,
                        vec![fh_eff, Value::UNDEF, Value::UNDEF],
                        Context::List,
                    )?;
                    if !vm.list_written && vm.list_buf.is_empty() && !v.is_undef() {
                        // Native handler returning a single scalar without populating list_buf
                        let is_perl_clos = h
                            .as_heap()
                            .and_then(|id| vm.heap.get(id))
                            .is_some_and(|o| matches!(o, HeapObj::Closure { func_id, .. } if (*func_id & 0x8000_0000) == 0 && *func_id != u32::MAX));
                        if !is_perl_clos {
                            vm.list_buf.push(v);
                        } else {
                            vm.heap.release(v);
                        }
                    } else {
                        vm.heap.release(v);
                    }
                    vm.list_written = true;
                    return Ok(Value::from_i48_unchecked(vm.list_buf.len() as i64));
                }
                vm.heap.retain(fh_eff);
                return invoke_overload_handler_ctx(
                    vm,
                    fh_eff,
                    h,
                    vec![fh_eff, Value::UNDEF, Value::UNDEF],
                    ctx,
                );
            }
        }
    }
    let io_id_opt = if let Some(&fh) = args.first() {
        resolve_io_id_ext(vm, fh)
    } else {
        vm.get_std_io(SymId::ARGV)
    };
    let Some(io_id) = io_id_opt else {
        if ctx == Context::List {
            for old in vm.list_buf.drain(..) {
                vm.heap.release(old);
            }
            vm.list_written = true;
        }
        return Ok(Value::UNDEF);
    };
    if let Some(&tie_obj) = vm.tied_handles.get(&io_id) {
        if ctx == Context::List {
            for old in vm.list_buf.drain(..) {
                vm.heap.release(old);
            }
            vm.list_written = false;
            let v = match call_tied_method_opt(vm, tie_obj, SymId::READLINE_METHOD, &[], Context::List) {
                Some(res) => res?,
                None => Value::UNDEF,
            };
            if !vm.list_written {
                vm.list_buf.push(v);
                vm.list_written = true;
            } else {
                vm.heap.release(v);
            }
            return Ok(Value::from_i48_unchecked(vm.list_buf.len() as i64));
        }
        return match call_tied_method_opt(vm, tie_obj, SymId::READLINE_METHOD, &[], Context::Scalar) {
            Some(res) => res,
            None => Ok(Value::UNDEF),
        };
    }
    let irs_v = vm.read_global_scalar_owned(SymId::MAIN, SymId::IRS)?;
    let irs_opt = if irs_v.is_defined(&vm.heap) {
        Some(irs_v.to_perl_string(&vm.heap, &vm.interner).into_owned())
    } else {
        None
    };
    vm.heap.release(irs_v);
    let is_utf8 = matches!(vm.heap.get(io_id), Some(HeapObj::Io(io)) if io.utf8_layer);
    if ctx == Context::List {
        let mut lines = Vec::new();
        let mut total_bytes: usize = 0;
        loop {
            vm.check_in_memory_read_budget_extra(
                io_id,
                None,
                false,
                irs_opt.as_deref().map(|s| s.as_bytes()),
                total_bytes,
            )?;
            let max_str = vm.budget.max_str_bytes;
            let rec = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                match io.read_record_capped(irs_opt.as_deref(), max_str) {
                    Ok(opt) => opt,
                    Err(e) if e.kind() == std::io::ErrorKind::OutOfMemory => {
                        return Err("Out of memory during string extend\n".to_owned());
                    }
                    Err(_) => None,
                }
            } else {
                None
            };
            match rec {
                Some(line) => {
                    vm.check_str_budget(line.len())?;
                    total_bytes = total_bytes.saturating_add(line.capacity());
                    vm.check_arr_and_heap_budget(
                        lines.len().saturating_add(1),
                        total_bytes.saturating_add(
                            lines
                                .len()
                                .saturating_add(1)
                                .saturating_mul(std::mem::size_of::<Value>()),
                        ),
                    )?;
                    lines.push(line);
                }
                None => break,
            }
        }
        for old in vm.list_buf.drain(..) {
            vm.heap.release(old);
        }
        let n = lines.len() as i64;
        for line in lines {
            let sv = vm.heap.alloc_str(line);
            if is_utf8 {
                crate::stdlib::mark_utf8_str_val(vm, sv);
            }
            let sv = taint_fresh_str(vm, sv);
            vm.list_buf.push(sv);
        }
        vm.list_written = true;
        Ok(Value::from_i48_unchecked(n))
    } else {
        vm.check_in_memory_read_budget_extra(
            io_id,
            None,
            false,
            irs_opt.as_deref().map(|s| s.as_bytes()),
            0,
        )?;
        let max_str = vm.budget.max_str_bytes;
        let rec = if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
            match io.read_record_capped(irs_opt.as_deref(), max_str) {
                Ok(opt) => opt,
                Err(e) if e.kind() == std::io::ErrorKind::OutOfMemory => {
                    return Err("Out of memory during string extend\n".to_owned());
                }
                Err(_) => None,
            }
        } else {
            None
        };
        match rec {
            Some(line) => {
                vm.check_str_budget(line.len())?;
                vm.check_heap_budget_add(line.capacity())?;
                let sv = vm.heap.alloc_str(line);
                if is_utf8 {
                    crate::stdlib::mark_utf8_str_val(vm, sv);
                }
                Ok(taint_fresh_str(vm, sv))
            }
            None => Ok(Value::UNDEF),
        }
    }
}

#[cold]
#[inline(never)]
fn ref_lvalue_elem_kind(vm: &Vm, target: GcId) -> Option<&'static str> {
    if let Some(HeapObj::LvalueElem { key, is_hash: false, .. }) = vm.heap.get(target) {
        let ks = key.to_perl_string(&vm.heap, &vm.interner);
        if ks.as_ref() == "\x00POS" || ks.as_ref() == "\x00KEYS" {
            return Some("LVALUE");
        }
    }
    vm.deref_lvalue_elem(Value::from_heap(target))
        .as_heap()
        .and_then(|id| vm.heap.get(id))
        .and_then(|o| match o {
            HeapObj::Regex(_) => Some("REGEXP"),
            HeapObj::Glob(_) => Some("GLOB"),
            _ => None,
        })
}

#[cold]
#[inline(never)]
fn is_core_sub_ref_context(vm: &Vm) -> bool {
    use crate::bytecode::Op;
    let Some(frame) = vm.frames.last() else {
        return false;
    };
    let Some(sub) = vm.subs.get(frame.func_id as usize) else {
        return false;
    };
    let call_ip = frame.ip.saturating_sub(1);
    let call_dst = match sub.ops.get(call_ip).copied() {
        Some(Op::CallNamed { dst, .. } | Op::CallValue { dst, .. } | Op::CallBuiltin { dst, .. }) => dst,
        _ => return false,
    };
    if matches!(
        sub.ops.get(frame.ip).copied(),
        Some(Op::MakeScalarRef { src, .. } | Op::MakeRef { src, .. }) if src == call_dst
    ) {
        return true;
    }
    if let Some(Op::NewArrayFromList { dst: arr_r }) = sub.ops.get(frame.ip).copied() {
        let end = (frame.ip + 12).min(sub.ops.len());
        for k in (frame.ip + 1)..end {
            if let Op::IndexGet { dst: el_r, target, is_hash: false, .. } = sub.ops[k] {
                if target == arr_r
                    && matches!(
                        sub.ops.get(k + 1).copied(),
                        Some(Op::MakeScalarRef { src, .. } | Op::MakeRef { src, .. }) if src == el_r
                    )
                {
                    return true;
                }
            }
        }
    }
    false
}

#[cold]
#[inline(never)]
fn core_sub_undef(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if let Some(&a0) = args.first() {
        let eff = vm.deref_lvalue_elem(a0).deref_cell(&vm.heap);
        if let Some(tid) = eff.as_blessable_or_target(&vm.heap) {
            match vm.heap.get(tid) {
                Some(HeapObj::ScalarCell(_)) => {
                    vm.write_cell_maybe_tied(tid, Value::UNDEF)?;
                }
                Some(HeapObj::Array(_)) => {
                    if vm.is_readonly(tid) || vm.is_readonly_match_array(tid) {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    if let Some(tie_obj) = vm.tied_arrays.get_live(tid, &vm.heap) {
                        if let Some(res) =
                            call_tied_method_opt(vm, tie_obj, SymId::CLEAR_METHOD, &[], Context::Void)
                        {
                            let r = res?;
                            vm.heap.release(r);
                        }
                    } else if let Some(HeapObj::Array(a)) = vm.heap.get_mut(tid) {
                        let old = std::mem::take(a);
                        if !vm.elem_ref_cells.is_empty() {
                            vm.splice_array_elem_refs(tid, 0, &old, 0);
                        }
                        if !vm.readonly_array_elems.is_empty() {
                            vm.clear_readonly_array_elems_for_array(tid);
                        }
                        vm.deleted_array_slots.remove(&tid);
                        for v in old {
                            vm.heap.release(v);
                        }
                    }
                }
                Some(HeapObj::Hash(_)) => {
                    if vm.is_named_capture_hash(tid) || vm.is_hash_restricted(tid) {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    vm.check_hash_clear_allowed(tid)?;
                    if !vm.each_iters.is_empty() {
                        vm.each_iters.remove(&tid.0);
                        vm.ext_state_mut::<HashMap<u32, HashSet<String>>>(EXT_EACH_HASH_KEYS)
                            .remove(&tid.0);
                        vm.ext_state_mut::<HashMap<u32, String>>(EXT_TIED_EACH_LAST_KEY)
                            .remove(&tid.0);
                    }
                    if let Some(tie_obj) = vm.tied_hashes.get_live(tid, &vm.heap) {
                        if let Some(res) =
                            call_tied_method_opt(vm, tie_obj, SymId::CLEAR_METHOD, &[], Context::Void)
                        {
                            let r = res?;
                            vm.heap.release(r);
                        }
                    } else {
                        let old_vals: Vec<Value> = if let Some(HeapObj::Hash(h)) = vm.heap.get_mut(tid) {
                            std::mem::take(h).into_values_vec()
                        } else {
                            Vec::new()
                        };
                        for v in old_vals {
                            vm.heap.release(v);
                        }
                    }
                }
                Some(HeapObj::Closure { func_id, .. }) => {
                    let fid = *func_id;
                    if fid != u32::MAX
                        && (fid & 0x8000_0000) == 0
                        && vm.frames.iter().any(|f| f.func_id == fid)
                    {
                        return Err(vm.err_at("Can't undef active subroutine"));
                    }
                    let target_val = Value::from_heap(tid);
                    let mut matching_globs: Vec<(SymId, SymId, GcId)> = Vec::new();
                    for (&(gp, gn), &gid) in &vm.stashes {
                        if let Some(HeapObj::Glob(g)) = vm.heap.get(gid) {
                            if g.code == Some(target_val) {
                                matching_globs.push((gp, gn, gid));
                            }
                        }
                    }
                    for (gp, gn, gid) in matching_globs {
                        let old_code = if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(gid) {
                            g.code.take()
                        } else {
                            None
                        };
                        if let Some(oc) = old_code {
                            vm.heap.release(oc);
                        }
                        vm.builtin_override_subs.remove(&(gp, gn));
                        vm.const_subs.remove(&(gp, gn));
                        vm.sub_proto_cache.remove(&(gp, gn));
                    }
                }
                Some(HeapObj::Glob(_)) => {
                    let (gpkg, gname, old_s, old_a, old_h, old_c, old_i, old_f) =
                        if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(tid) {
                            (
                                g.package,
                                g.name,
                                g.scalar.take(),
                                g.array.take(),
                                g.hash.take(),
                                g.code.take(),
                                g.io.take(),
                                g.format.take(),
                            )
                        } else {
                            (SymId::EMPTY, SymId::EMPTY, None, None, None, None, None, None)
                        };
                    if let Some(id) = old_s { vm.heap.release_id(id); }
                    if let Some(id) = old_a { vm.heap.release_id(id); }
                    if let Some(id) = old_h { vm.heap.release_id(id); }
                    if let Some(v) = old_c {
                        vm.builtin_override_subs.remove(&(gpkg, gname));
                        vm.const_subs.remove(&(gpkg, gname));
                        vm.sub_proto_cache.remove(&(gpkg, gname));
                        vm.heap.release(v);
                    }
                    if let Some(id) = old_i { vm.heap.release_id(id); }
                    if let Some(id) = old_f { vm.heap.release_id(id); }
                    if gpkg == SymId::MAIN && gname == SymId::UNDERSCORE {
                        let cid = vm.heap.alloc_cell(Value::UNDEF);
                        if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(tid) {
                            g.scalar = Some(cid);
                        } else {
                            vm.heap.release_id(cid);
                        }
                        vm.underscore_cell = cid;
                        vm.underscore_array_undef = true;
                    }
                }
                _ => {}
            }
        }
    }
    if vm.next_call_lvalue || vm.frames.last().is_some_and(|f| f.expect_lvalue) {
        vm.next_call_lvalue = false;
        let cid = vm.heap.alloc_cell(Value::UNDEF);
        let rv = vm.heap.alloc_ref(cid);
        vm.heap.release_id(cid);
        return Ok(rv);
    }
    if is_core_sub_ref_context(vm) {
        let undef_id = vm.get_sv_const_cell(0);
        vm.heap.retain_id(undef_id);
        return Ok(Value::from_heap(undef_id));
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn is_core_list_builtin(bid: BuiltinId, arg_len: usize) -> bool {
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
    ) || (bid == BuiltinId::Select && arg_len == 4)
}

#[cold]
#[inline(never)]
fn core_sub_break_or_continue(vm: &mut Vm, is_break: bool) -> VmResult<Value> {
    use crate::bytecode::Op;
    let target_ip: Option<usize> = (|| {
        let frame = vm.frames.last()?;
        let sub = vm.subs.get(frame.func_id as usize)?;
        let cur_ip = frame.ip;
        let ops = &sub.ops;
        let mut best: Option<(usize, usize)> = None;
        for (j, op) in ops.iter().enumerate() {
            if j >= cur_ip {
                break;
            }
            if let Op::JumpIfFalse { target, .. } = *op {
                let when_end = target as usize;
                if when_end <= cur_ip || when_end == 0 || when_end > ops.len() {
                    continue;
                }
                let has_when_match = ops[j.saturating_sub(8)..j]
                    .iter()
                    .any(|o| matches!(o, Op::SmartMatch { .. }));
                if !has_when_match {
                    continue;
                }
                if let Some(Op::Jump { target: given_end }) = ops.get(when_end - 1).copied() {
                    if (given_end as usize) >= when_end {
                        best = Some((when_end, given_end as usize));
                    }
                }
            }
        }
        let (when_end, _given_end) = best?;
        if is_break {
            Some(when_end - 1)
        } else {
            Some(when_end)
        }
    })();
    if let Some(ip) = target_ip {
        if let Some(frame) = vm.frames.last_mut() {
            frame.ip = ip;
        }
        return Ok(Value::UNDEF);
    }
    if is_break {
        Err(vm.err_at("Can't \"break\" outside a given block"))
    } else {
        Err(vm.err_at("Can't \"continue\" outside a when block"))
    }
}

#[cold]
#[inline(never)]
fn core_sub_resolve_lvalue_arg0(vm: &Vm, arg0: Value) -> Value {
    if arg0.as_heap().is_some_and(|id| {
        matches!(
            vm.heap.get(id),
            Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
        )
    }) {
        return arg0;
    }
    for pframe in vm.frames.iter().rev().take(2) {
        if let Some(sub) = vm.subs.get(pframe.func_id as usize) {
            if vm.interner.resolve(sub.name) == "__perlrs_lv_amp_thunk" {
                if let Some(aid) = pframe.args_id {
                    if let Some(HeapObj::Array(arr)) = vm.heap.get(aid) {
                        if let Some(&orig) = arr.first() {
                            return orig;
                        }
                    }
                } else if pframe.arg_len > 0 {
                    if let Some(&orig) = vm.arg_stack.get(pframe.arg_base) {
                        return orig;
                    }
                }
            }
        }
    }
    arg0
}

#[cold]
#[inline(never)]
fn core_sub_arg_keeps_lvalue(kw: &str, idx: usize) -> bool {
    match kw {
        "formline" => true,
        "accept" | "open" | "opendir" | "socket" | "sysopen" | "select" | "substr" | "vec"
        | "tie" | "untie" | "tied" | "dbmopen" | "pos" | "undef" | "lock" | "push" | "pop"
        | "shift" | "unshift" | "splice" | "keys" | "values" | "each" => idx == 0,
        "pipe" | "socketpair" => idx == 0 || idx == 1,
        "read" | "sysread" | "recv" => idx == 1,
        _ => false,
    }
}

#[cold]
#[inline(never)]
pub fn dispatch_core_sub(vm: &mut Vm, kw: &str, mut args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    if matches!(
        kw,
        "chdir"
            | "chomp"
            | "chop"
            | "defined"
            | "delete"
            | "eof"
            | "exec"
            | "exists"
            | "lstat"
            | "split"
            | "stat"
            | "system"
            | "truncate"
            | "unlink"
    ) {
        return Err(vm.err_at(&format!("&CORE::{} cannot be called directly", kw)));
    }
    let proto_opt = core_keyword_proto(kw).flatten();
    let mut owned_tmp: Vec<Value> = Vec::new();
    if let Some(proto) = proto_opt {
        check_core_sub_proto(vm, kw, proto, &args)?;
        if proto.starts_with('_') && args.is_empty() {
            let (u, owned) = read_underscore_maybe_tied(vm)?;
            if !owned {
                vm.heap.retain(u);
            }
            owned_tmp.push(u);
            args.push(u);
        } else if proto == "$_" && args.len() == 1 {
            let (u, owned) = read_underscore_maybe_tied(vm)?;
            if !owned {
                vm.heap.retain(u);
            }
            owned_tmp.push(u);
            args.push(u);
        }
    }
    for (idx, a) in args.iter_mut().enumerate() {
        if !core_sub_arg_keeps_lvalue(kw, idx) {
            match read_lvalue_arg_maybe_tied(vm, *a) {
                Ok((val, owned)) => {
                    if owned {
                        owned_tmp.push(val);
                    }
                    *a = val;
                }
                Err(e) => {
                    for o in owned_tmp {
                        vm.heap.release(o);
                    }
                    return Err(e);
                }
            }
        }
    }
    let result: VmResult<Value> = 'core_dispatch: {
    match kw {
        "__FILE__" => break 'core_dispatch Ok(vm.heap.alloc_str(vm.current_file().to_owned())),
        "__LINE__" => break 'core_dispatch Ok(Value::from_i48_unchecked(vm.current_line() as i64)),
        "__PACKAGE__" => {
            let p = vm.interner.resolve(vm.current_package()).to_owned();
            break 'core_dispatch Ok(vm.heap.alloc_str(p));
        }
        "__SUB__" => break 'core_dispatch Ok(core_sub_current_sub(vm)),
        "break" => break 'core_dispatch core_sub_break_or_continue(vm, true),
        "continue" => break 'core_dispatch core_sub_break_or_continue(vm, false),
        "caller" => break 'core_dispatch core_sub_caller(vm, &args, ctx),
        "evalbytes" => break 'core_dispatch core_sub_evalbytes(vm, &args, ctx),
        "readline" => break 'core_dispatch core_sub_readline(vm, &args, ctx),
        "scalar" => {
            let v = args.first().copied().unwrap_or(Value::UNDEF);
            vm.heap.retain(v);
            break 'core_dispatch Ok(v);
        }
        "not" => {
            let (v, owned) = read_arg0_or_underscore(vm, &args)?;
            let tres = (|| -> VmResult<bool> {
                if !vm.overloads.is_empty() && vm.is_overloaded(v) {
                    if let Some(res) = vm.call_unary_overload(v, "bool") {
                        let bv = res?;
                        let b = bv.is_truthy(&vm.heap);
                        vm.heap.release(bv);
                        return Ok(b);
                    }
                }
                Ok(v.is_truthy(&vm.heap))
            })();
            if owned {
                vm.heap.release(v);
            }
            let t = tres?;
            break 'core_dispatch Ok(if !t { Value::ONE } else { Value::FALSE });
        }
        "undef" => break 'core_dispatch core_sub_undef(vm, &args),
        "lock" => {
            let v = args.first().copied().unwrap_or(Value::UNDEF);
            let eff = vm.deref_lvalue_elem(v).deref_cell(&vm.heap);
            if let Some(tid) = eff.as_ref_target(&vm.heap) {
                if matches!(vm.heap.get(tid), Some(HeapObj::ScalarCell(_) | HeapObj::Glob(_))) {
                    vm.heap.retain_id(tid);
                    break 'core_dispatch Ok(Value::from_heap(tid));
                }
            }
            vm.heap.retain(eff);
            break 'core_dispatch Ok(eff);
        }
        "pos" => {
            let target = args
                .first()
                .and_then(|&v| {
                    vm.deref_lvalue_elem(v)
                        .deref_cell(&vm.heap)
                        .as_ref_target(&vm.heap)
                })
                .map(Value::from_heap)
                .unwrap_or_else(|| {
                    Value::from_heap(vm.ensure_global_scalar_cell(SymId::MAIN, SymId::UNDERSCORE))
                });
            break 'core_dispatch builtin_pos_cold(vm, &[target]);
        }
        "substr" if (args.len() == 2 || args.len() == 3) && vm.frames.last().is_some_and(|f| f.expect_lvalue) => {
            let tv = core_sub_resolve_lvalue_arg0(vm, args[0]);
            let off_v = args[1].to_i64(&vm.heap);
            let len_v = args.get(2).and_then(|lv| {
                if lv.is_defined(&vm.heap) {
                    Some(lv.to_i64(&vm.heap))
                } else {
                    None
                }
            });
            let tid = if let Some(raw_id) = tv.as_heap() {
                let id = match vm.heap.get(raw_id) {
                    Some(HeapObj::Ref(inner)) => *inner,
                    Some(HeapObj::WeakRef(inner, gen)) if vm.heap.is_alive_gen(*inner, *gen) => *inner,
                    _ => raw_id,
                };
                vm.heap.retain_id(id);
                id
            } else {
                vm.heap.alloc(HeapObj::ScalarCell(tv))
            };
            vm.has_lvalue_substr = true;
            let lv_id = vm.heap.alloc(HeapObj::LvalueSubstr {
                target: tid,
                offset: off_v,
                len: crate::gc::encode_lvalue_len(len_v),
                is_vec: false,
            });
            let rv = vm.heap.alloc_ref(lv_id);
            vm.heap.release_id(lv_id);
            break 'core_dispatch Ok(rv);
        }
        "vec" if args.len() >= 3 && vm.frames.last().is_some_and(|f| f.expect_lvalue) => {
            let tv = core_sub_resolve_lvalue_arg0(vm, args[0]);
            let off_val = args[1];
            let off_v = if let Some(bi) = off_val.as_exact_i128(&vm.heap) {
                bi.clamp(i64::MIN as i128, i64::MAX as i128) as i64
            } else {
                let f = off_val.to_f64(&vm.heap);
                if f >= 9.0e15 {
                    i64::MAX
                } else {
                    off_val.to_i64(&vm.heap)
                }
            };
            let bits_v = args[2].to_i64(&vm.heap);
            let tid = if let Some(raw_id) = tv.as_heap() {
                let id = match vm.heap.get(raw_id) {
                    Some(HeapObj::Ref(inner)) => *inner,
                    Some(HeapObj::WeakRef(inner, gen)) if vm.heap.is_alive_gen(*inner, *gen) => *inner,
                    _ => raw_id,
                };
                vm.heap.retain_id(id);
                id
            } else {
                vm.heap.alloc(HeapObj::ScalarCell(tv))
            };
            vm.has_lvalue_substr = true;
            let lv_id = vm.heap.alloc(HeapObj::LvalueSubstr {
                target: tid,
                offset: off_v,
                len: crate::gc::encode_lvalue_len(Some(bits_v)),
                is_vec: true,
            });
            let rv = vm.heap.alloc_ref(lv_id);
            vm.heap.release_id(lv_id);
            break 'core_dispatch Ok(rv);
        }
        "keys" if vm.frames.last().is_some_and(|f| f.expect_lvalue) => {
            if ctx == Context::List {
                break 'core_dispatch Err(vm.err_at("Can't modify keys in list assignment"));
            }
            if let Some(tid) = args
                .first()
                .and_then(|&v| read_lvalue_slot(vm, v).deref_cell(&vm.heap).as_ref_target(&vm.heap))
            {
                if matches!(vm.heap.get(tid), Some(HeapObj::Hash(_))) {
                    vm.heap.retain_id(tid);
                    let key = Value::from_small_str("\x00KEYS").unwrap_or(Value::UNDEF);
                    let lv_id = vm.heap.alloc(HeapObj::LvalueElem {
                        container: tid,
                        key,
                        is_hash: false,
                    });
                    let rv = vm.heap.alloc_ref(lv_id);
                    vm.heap.release_id(lv_id);
                    vm.has_lvalue_substr = true;
                    break 'core_dispatch Ok(rv);
                }
            }
        }
        "push" | "pop" | "shift" | "unshift" | "splice" | "keys" | "values" | "each" => {
            if let Some(first) = args.first_mut() {
                if let Some(tid) = read_lvalue_slot(vm, *first).deref_cell(&vm.heap).as_ref_target(&vm.heap) {
                    *first = Value::from_heap(tid);
                }
            }
        }
        "read" | "sysread" | "recv" => {
            if let Some(second) = args.get_mut(1) {
                if let Some(tid) = vm
                    .deref_lvalue_elem(*second)
                    .deref_cell(&vm.heap)
                    .as_ref_target(&vm.heap)
                {
                    *second = Value::from_heap(tid);
                }
            }
        }
        _ => {}
    }
    let bid = match kw {
        "abs" => BuiltinId::Abs,
        "accept" => BuiltinId::Accept,
        "alarm" => BuiltinId::Alarm,
        "atan2" => BuiltinId::Atan2,
        "bind" => BuiltinId::Bind,
        "binmode" => BuiltinId::Binmode,
        "bless" => BuiltinId::Bless,
        "chmod" => BuiltinId::Chmod,
        "chown" => BuiltinId::Chown,
        "chr" => BuiltinId::Chr,
        "chroot" => BuiltinId::Chroot,
        "close" => BuiltinId::Close,
        "closedir" => BuiltinId::Closedir,
        "connect" => BuiltinId::Connect,
        "cos" => BuiltinId::Cos,
        "crypt" => BuiltinId::Crypt,
        "dbmclose" => BuiltinId::Dbmclose,
        "dbmopen" => BuiltinId::Dbmopen,
        "die" => BuiltinId::Die,
        "each" => BuiltinId::Each,
        "endgrent" => BuiltinId::Endgrent,
        "endhostent" => BuiltinId::Endhostent,
        "endnetent" => BuiltinId::Endnetent,
        "endprotoent" => BuiltinId::Endprotoent,
        "endpwent" => BuiltinId::Endpwent,
        "endservent" => BuiltinId::Endservent,
        "exit" => BuiltinId::Exit,
        "exp" => BuiltinId::Exp,
        "fc" => BuiltinId::Fc,
        "fcntl" => BuiltinId::Fcntl,
        "fileno" => BuiltinId::Fileno,
        "flock" => BuiltinId::Flock,
        "fork" => BuiltinId::Fork,
        "formline" => BuiltinId::Formline,
        "getc" => BuiltinId::Getc,
        "getgrent" => BuiltinId::Getgrent,
        "getgrgid" => BuiltinId::Getgrgid,
        "getgrnam" => BuiltinId::Getgrnam,
        "gethostbyaddr" => BuiltinId::Gethostbyaddr,
        "gethostbyname" => BuiltinId::Gethostbyname,
        "gethostent" => BuiltinId::Gethostent,
        "getlogin" => BuiltinId::Getlogin,
        "getnetbyaddr" => BuiltinId::Getnetbyaddr,
        "getnetbyname" => BuiltinId::Getnetbyname,
        "getnetent" => BuiltinId::Getnetent,
        "getpeername" => BuiltinId::Getpeername,
        "getpgrp" => BuiltinId::Getpgrp,
        "getppid" => BuiltinId::Getppid,
        "getpriority" => BuiltinId::Getpriority,
        "getprotobyname" => BuiltinId::Getprotobyname,
        "getprotobynumber" => BuiltinId::Getprotobynumber,
        "getprotoent" => BuiltinId::Getprotoent,
        "getpwent" => BuiltinId::Getpwent,
        "getpwnam" => BuiltinId::Getpwnam,
        "getpwuid" => BuiltinId::Getpwuid,
        "getservbyname" => BuiltinId::Getservbyname,
        "getservbyport" => BuiltinId::Getservbyport,
        "getservent" => BuiltinId::Getservent,
        "getsockname" => BuiltinId::Getsockname,
        "getsockopt" => BuiltinId::Getsockopt,
        "glob" => BuiltinId::Glob,
        "gmtime" => BuiltinId::Gmtime,
        "hex" => BuiltinId::Hex,
        "index" => BuiltinId::Index,
        "int" => BuiltinId::Int,
        "ioctl" => BuiltinId::Ioctl,
        "join" => BuiltinId::Join,
        "keys" => BuiltinId::Keys,
        "kill" => BuiltinId::Kill,
        "lc" => BuiltinId::Lc,
        "lcfirst" => BuiltinId::Lcfirst,
        "length" => BuiltinId::Length,
        "link" => BuiltinId::Link,
        "listen" => BuiltinId::Listen,
        "localtime" => BuiltinId::Localtime,
        "log" => BuiltinId::Log,
        "mkdir" => BuiltinId::Mkdir,
        "msgctl" => BuiltinId::Msgctl,
        "msgget" => BuiltinId::Msgget,
        "msgrcv" => BuiltinId::Msgrcv,
        "msgsnd" => BuiltinId::Msgsnd,
        "oct" => BuiltinId::Oct,
        "open" => BuiltinId::Open,
        "opendir" => BuiltinId::Opendir,
        "ord" => BuiltinId::Ord,
        "pack" => BuiltinId::Pack,
        "pipe" => BuiltinId::Pipe,
        "pop" => BuiltinId::Pop,
        "prototype" => BuiltinId::Prototype,
        "push" => BuiltinId::Push,
        "quotemeta" => BuiltinId::Quotemeta,
        "rand" => BuiltinId::Rand,
        "read" => BuiltinId::Read,
        "readdir" => BuiltinId::Readdir,
        "readlink" => BuiltinId::Readlink,
        "readpipe" => BuiltinId::Readpipe,
        "recv" => BuiltinId::Recv,
        "ref" => BuiltinId::Ref,
        "rename" => BuiltinId::Rename,
        "reset" => BuiltinId::Reset,
        "reverse" => BuiltinId::Reverse,
        "rewinddir" => BuiltinId::Rewinddir,
        "rindex" => BuiltinId::Rindex,
        "rmdir" => BuiltinId::Rmdir,
        "seek" => BuiltinId::Seek,
        "seekdir" => BuiltinId::Seekdir,
        "select" => BuiltinId::Select,
        "semctl" => BuiltinId::Semctl,
        "semget" => BuiltinId::Semget,
        "semop" => BuiltinId::Semop,
        "send" => BuiltinId::Send,
        "setgrent" => BuiltinId::Setgrent,
        "sethostent" => BuiltinId::Sethostent,
        "setnetent" => BuiltinId::Setnetent,
        "setpgrp" => BuiltinId::Setpgrp,
        "setpriority" => BuiltinId::Setpriority,
        "setprotoent" => BuiltinId::Setprotoent,
        "setpwent" => BuiltinId::Setpwent,
        "setservent" => BuiltinId::Setservent,
        "setsockopt" => BuiltinId::Setsockopt,
        "shift" => BuiltinId::Shift,
        "shmctl" => BuiltinId::Shmctl,
        "shmget" => BuiltinId::Shmget,
        "shmread" => BuiltinId::Shmread,
        "shmwrite" => BuiltinId::Shmwrite,
        "shutdown" => BuiltinId::Shutdown,
        "sin" => BuiltinId::Sin,
        "sleep" => BuiltinId::Sleep,
        "socket" => BuiltinId::Socket,
        "socketpair" => BuiltinId::Socketpair,
        "splice" => BuiltinId::Splice,
        "sprintf" => BuiltinId::Sprintf,
        "sqrt" => BuiltinId::Sqrt,
        "srand" => BuiltinId::Srand,
        "study" => BuiltinId::Study,
        "substr" => BuiltinId::Substr,
        "symlink" => BuiltinId::Symlink,
        "syscall" => BuiltinId::Syscall,
        "sysopen" => BuiltinId::Sysopen,
        "sysread" => BuiltinId::Sysread,
        "sysseek" => BuiltinId::Sysseek,
        "syswrite" => BuiltinId::Syswrite,
        "tell" => BuiltinId::Tell,
        "telldir" => BuiltinId::Telldir,
        "tie" => BuiltinId::Tie,
        "tied" => BuiltinId::Tied,
        "time" => BuiltinId::Time,
        "times" => BuiltinId::Times,
        "uc" => BuiltinId::Uc,
        "ucfirst" => BuiltinId::Ucfirst,
        "umask" => BuiltinId::Umask,
        "unpack" => BuiltinId::Unpack,
        "unshift" => BuiltinId::Unshift,
        "untie" => BuiltinId::Untie,
        "utime" => BuiltinId::Utime,
        "values" => BuiltinId::Values,
        "vec" => BuiltinId::Vec,
        "wait" => BuiltinId::Wait,
        "waitpid" => BuiltinId::Waitpid,
        "wantarray" => BuiltinId::Wantarray,
        "warn" => BuiltinId::Warn,
        "write" => BuiltinId::Write,
        _ => {
            break 'core_dispatch Err(vm.err_at(&format!(
                "Undefined subroutine &CORE::{} called",
                kw
            )));
        }
    };
    let arg_len = args.len();
    let res = call_builtin(vm, bid, args, None, ctx);
    if res.is_ok() && ctx == Context::List && is_core_list_builtin(bid, arg_len) {
        vm.list_written = true;
    }
    res
    };
    for o in owned_tmp {
        vm.heap.release(o);
    }
    result
}

#[inline(never)]
fn builtin_prototype(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    let (arg, arg_owned) = read_arg0_or_underscore(vm, args)?;
    let pres = (|| -> VmResult<Value> {
        let is_ref_or_code = arg.as_ref_target(&vm.heap).is_some()
            || arg
                .as_heap()
                .is_some_and(|id| matches!(vm.heap.get(id), Some(HeapObj::Closure { .. })));
        if !is_ref_or_code {
            let name = arg.to_perl_string(&vm.heap, &vm.interner);
            if let Some(kw) = name.strip_prefix("CORE::") {
                return match core_keyword_proto(kw) {
                    Some(Some(v)) => Ok(vm.heap.alloc_str(v.to_owned())),
                    Some(None) => Ok(Value::UNDEF),
                    None => Err(format!(
                        "Can't find an opnumber for \"{}\" at {} line {}.\n",
                        kw,
                        vm.current_file(),
                        vm.current_line()
                    )),
                };
            }
        }
        match find_core_sub_proto(vm, arg)
            .or_else(|| vm.get_sub_proto(arg))
            .or_else(|| find_stub_sub_proto(vm, arg))
        {
            Some(p) => {
                let is_non_ascii = !p.is_ascii();
                let v = vm.heap.alloc_str(p);
                if is_non_ascii {
                    if let Some(id) = v.as_heap() {
                        vm.heap.set_utf8_flag(id, true);
                    }
                }
                Ok(v)
            }
            None => Ok(Value::UNDEF),
        }
    })();
    if arg_owned {
        vm.heap.release(arg);
    }
    pres
}

#[inline(never)]
fn find_core_sub_proto(vm: &Vm, arg: Value) -> Option<String> {
    let mut cur = arg;
    for _ in 0..8 {
        let id = cur.as_heap()?;
        match vm.heap.get(id)? {
            HeapObj::Closure { func_id, .. }
                if *func_id != u32::MAX && (*func_id & 0x8000_0000) != 0 =>
            {
                let idx = (*func_id & 0x7FFF_FFFF) as usize;
                if let Some(crate::vm::SubEntry::CoreSub(sym)) = vm.native_entries.get(idx) {
                    return core_keyword_proto(vm.interner.resolve(*sym))
                        .flatten()
                        .map(str::to_owned);
                }
                return None;
            }
            HeapObj::Ref(tid) => cur = Value::from_heap(*tid),
            HeapObj::WeakRef(tid, gen) if vm.heap.is_alive_gen(*tid, *gen) => {
                cur = Value::from_heap(*tid);
            }
            HeapObj::ScalarCell(inner) => cur = *inner,
            _ => return None,
        }
    }
    None
}

#[inline(never)]
fn find_stub_sub_proto(vm: &Vm, arg: Value) -> Option<String> {
    if let Some((b, l)) = arg.as_small_str() {
        let name = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
        return find_stub_sub_proto_by_name(vm, name);
    }
    let mut cur = arg;
    for _ in 0..8 {
        let id = cur.as_heap()?;
        match vm.heap.get(id)? {
            HeapObj::Closure { func_id: u32::MAX, package, .. } => {
                let target_val = Value::from_heap(id);
                for (&(gpkg, gsym), &gid) in &vm.stashes {
                    if gpkg == *package {
                        if let Some(HeapObj::Glob(g)) = vm.heap.get(gid) {
                            if g.code == Some(target_val) {
                                return vm.sub_proto_cache.get(&(gpkg, gsym)).cloned();
                            }
                        }
                    }
                }
                return None;
            }
            HeapObj::Closure { func_id, .. } if (*func_id & 0x8000_0000) != 0 => {
                let idx = (*func_id & 0x7FFF_FFFF) as usize;
                return match vm.native_entries.get(idx) {
                    Some(crate::vm::SubEntry::Constant(_) | crate::vm::SubEntry::ConstantList(_)) => {
                        Some(String::new())
                    }
                    Some(crate::vm::SubEntry::CoreSub(sym)) => {
                        core_keyword_proto(vm.interner.resolve(*sym))
                            .flatten()
                            .map(str::to_owned)
                    }
                    _ => None,
                };
            }
            HeapObj::Ref(tid) => cur = Value::from_heap(*tid),
            HeapObj::WeakRef(tid, gen) if vm.heap.is_alive_gen(*tid, *gen) => {
                cur = Value::from_heap(*tid);
            }
            HeapObj::ScalarCell(inner) => cur = *inner,
            HeapObj::Str(name) => return find_stub_sub_proto_by_name(vm, name),
            _ => return None,
        }
    }
    None
}

#[cold]
#[inline(never)]
fn find_stub_sub_proto_by_name(vm: &Vm, name: &str) -> Option<String> {
    let norm = crate::vm::normalize_symref_legacy_sep(name);
    let norm: &str = norm.as_ref();
    let (pkg, short) = if let Some(pos) = norm.rfind("::") {
        let p = &norm[..pos];
        let s = &norm[pos + 2..];
        let psym = if p.is_empty() {
            SymId::MAIN
        } else {
            vm.interner.get(p)?
        };
        (psym, vm.interner.get(s)?)
    } else {
        (vm.current_package(), vm.interner.get(norm)?)
    };
    let (found_pkg, cv) = if let Some(cv) = vm.find_sub_in_pkg(pkg, short) {
        (pkg, cv)
    } else if !norm.contains("::") {
        if let Some(p) = vm.sub_proto_cache.get(&(pkg, short)) {
            return Some(p.clone());
        }
        if let Some(cv) = vm.find_sub_in_pkg(SymId::MAIN, short) {
            (SymId::MAIN, cv)
        } else {
            return vm.sub_proto_cache.get(&(SymId::MAIN, short)).cloned();
        }
    } else {
        return vm.sub_proto_cache.get(&(pkg, short)).cloned();
    };
    if let Some(cid) = cv.as_heap() {
        match vm.heap.get(cid) {
            Some(HeapObj::Closure { func_id: u32::MAX, .. }) => {
                return vm.sub_proto_cache.get(&(found_pkg, short)).cloned();
            }
            Some(HeapObj::Closure { func_id, .. }) if (*func_id & 0x8000_0000) == 0 => {
                return vm.subs.get(*func_id as usize).and_then(|s| s.proto.clone());
            }
            Some(HeapObj::Closure { func_id, .. })
                if (*func_id & 0x8000_0000) != 0 =>
            {
                let idx = (*func_id & 0x7FFF_FFFF) as usize;
                match vm.native_entries.get(idx) {
                    Some(crate::vm::SubEntry::Constant(_) | crate::vm::SubEntry::ConstantList(_)) => {
                        return Some(String::new());
                    }
                    Some(crate::vm::SubEntry::CoreSub(sym)) => {
                        return core_keyword_proto(vm.interner.resolve(*sym))
                            .flatten()
                            .map(str::to_owned);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    None
}

#[inline(never)]
fn vivify_selected_glob_io(vm: &mut Vm) {
    let Some(ret) = vm.selected_fh_ret else {
        return;
    };
    let Some(gid) = extract_glob_gc_id(vm, ret) else {
        return;
    };
    let needs_io = matches!(vm.heap.get(gid), Some(HeapObj::Glob(g)) if g.io.is_none());
    if !needs_io {
        return;
    }
    let mut io = IoObj::from_in_memory_read(Vec::new());
    io.inner = IoInner::Closed;
    let io_id = vm.heap.alloc_io(io);
    set_glob_obj_io(vm, gid, io_id);
    vm.selected_fh = Some(io_id);
    vm.heap.release_id(io_id);
}

#[inline(never)]
fn tied_hash_scalar_or_firstkey(vm: &mut Vm, hash_id: GcId, tie_obj: Value) -> VmResult<Value> {
    let scalar_sym = vm.interner.intern("SCALAR");
    if let Some(res) = call_tied_method_opt(vm, tie_obj, scalar_sym, &[], Context::Scalar) {
        return res;
    }
    let cur_gen = vm.heap.gen_of(hash_id);
    if vm.each_iters.contains_key(&hash_id.0)
        && vm
            .rare_state
            .as_deref()
            .and_then(|r| r.each_iter_gens.get(&hash_id.0).copied())
            == Some(cur_gen)
    {
        return Ok(Value::ONE);
    }
    if let Some(first_res) = call_tied_method_opt(vm, tie_obj, SymId::FIRSTKEY, &[], Context::Scalar) {
        let first = first_res?;
        let has_any = first.is_defined(&vm.heap);
        vm.heap.release(first);
        return Ok(if has_any { Value::ONE } else { Value::FALSE });
    }
    Ok(Value::FALSE)
}

#[cold]
#[inline(never)]
fn builtin_each_tied_hash(vm: &mut Vm, id: GcId, tie_obj: Value, ctx: Context) -> VmResult<Value> {
    let cur_gen = vm.heap.gen_of(id);
    let started = vm.each_iters.contains_key(&id.0)
        && vm
            .rare_state
            .as_deref()
            .and_then(|r| r.each_iter_gens.get(&id.0).copied())
            == Some(cur_gen);
    let key = if !started {
        match call_tied_method_opt(vm, tie_obj, SymId::FIRSTKEY, &[], Context::Scalar) {
            Some(r) => r?,
            None => Value::UNDEF,
        }
    } else {
        let prev_k_opt = vm
            .ext_state::<HashMap<u32, String>>(EXT_TIED_EACH_LAST_KEY)
            .and_then(|m| m.get(&id.0).cloned());
        let prev_val = match prev_k_opt {
            Some(s) => vm.heap.alloc_str(s),
            None => Value::UNDEF,
        };
        let next_res = call_tied_method_opt(vm, tie_obj, SymId::NEXTKEY, &[prev_val], Context::Scalar);
        vm.heap.release(prev_val);
        match next_res {
            Some(r) => r?,
            None => Value::UNDEF,
        }
    };
    if !key.is_defined(&vm.heap) {
        vm.each_iters.remove(&id.0);
        vm.ext_state_mut::<HashMap<u32, String>>(EXT_TIED_EACH_LAST_KEY)
            .remove(&id.0);
        vm.list_buf.clear();
        return Ok(Value::UNDEF);
    }
    let key_str = key.to_perl_string(&vm.heap, &vm.interner).into_owned();
    vm.ext_state_mut::<HashMap<u32, String>>(EXT_TIED_EACH_LAST_KEY)
        .insert(id.0, key_str);
    vm.each_iters.insert(id.0, 1);
    vm.rare_mut().each_iter_gens.insert(id.0, cur_gen);
    if ctx == Context::List {
        let val = match call_tied_method_opt(vm, tie_obj, SymId::FETCH, &[key], Context::Scalar) {
            Some(r) => r?,
            None => Value::UNDEF,
        };
        vm.list_buf.clear();
        vm.list_buf.push(key);
        vm.list_buf.push(val);
        return Ok(Value::from_i48_unchecked(2));
    }
    Ok(key)
}

#[cold]
#[inline(never)]
fn builtin_each_tied_array(vm: &mut Vm, id: GcId, tie_obj: Value, ctx: Context) -> VmResult<Value> {
    let cur_gen = vm.heap.gen_of(id);
    let gen_ok = vm
        .rare_state
        .as_deref()
        .and_then(|r| r.each_iter_gens.get(&id.0).copied())
        == Some(cur_gen);
    let idx = if gen_ok {
        vm.each_iters.get(&id.0).copied().unwrap_or(0)
    } else {
        vm.each_iters.remove(&id.0);
        0
    };
    let sz = match call_tied_method_opt(vm, tie_obj, SymId::FETCHSIZE, &[], Context::Scalar) {
        Some(r) => {
            let rv = r?;
            let n = rv.to_i64(&vm.heap).max(0) as usize;
            vm.heap.release(rv);
            n
        }
        None => 0,
    };
    if idx >= sz {
        vm.each_iters.remove(&id.0);
        vm.list_buf.clear();
        return Ok(Value::UNDEF);
    }
    vm.each_iters.insert(id.0, idx + 1);
    vm.rare_mut().each_iter_gens.insert(id.0, cur_gen);
    let iv = Value::from_i48_unchecked(idx as i64);
    if ctx == Context::List {
        let val = match call_tied_method_opt(vm, tie_obj, SymId::FETCH, &[iv], Context::Scalar) {
            Some(r) => r?,
            None => Value::UNDEF,
        };
        vm.list_buf.clear();
        vm.list_buf.push(iv);
        vm.list_buf.push(val);
        return Ok(Value::from_i48_unchecked(2));
    }
    Ok(iv)
}

#[inline(never)]
fn is_builtin_bool_context(vm: &Vm, strict_discard: bool) -> bool {
    use crate::bytecode::Op;
    let Some(frame) = vm.frames.last() else {
        return false;
    };
    let Some(sub) = vm.subs.get(frame.func_id as usize) else {
        return false;
    };
    let call_ip = frame.ip.saturating_sub(1);
    let Some(Op::CallBuiltin { dst, .. }) = sub.ops.get(call_ip).copied() else {
        return false;
    };
    match sub.ops.get(frame.ip).copied() {
        Some(Op::Not { src, .. }) if src == dst => true,
        Some(Op::JumpIfFalse { cond, .. }) if cond == dst => {
            if !strict_discard {
                return true;
            }
            !matches!(
                sub.ops.get(frame.ip + 1),
                Some(Op::Move { src, .. } | Op::StoreCell { src, .. } | Op::StoreGlobal { src, .. })
                    if *src == dst
            )
        }
        Some(Op::Move { src, .. }) if src == dst => matches!(
            sub.ops.get(frame.ip + 1).copied(),
            Some(Op::JumpIfFalse { cond, .. } | Op::JumpIfTrue { cond, .. }) if cond == dst
        ),
        _ => false,
    }
}

#[cold]
#[inline(never)]
fn infer_fh_conflict_name(vm: &Vm, fh_arg: Value) -> String {
    if let Some((b, l)) = fh_arg.as_small_str() {
        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
        let clean = s.strip_prefix("*main::").or_else(|| s.strip_prefix('*')).unwrap_or(s);
        return clean.to_owned();
    }
    if let Some(id) = fh_arg.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::Str(s)) => {
                let clean = s.strip_prefix("*main::").or_else(|| s.strip_prefix('*')).unwrap_or(s);
                return clean.to_owned();
            }
            Some(HeapObj::Glob(g)) if g.name != SymId::EMPTY => {
                return vm.interner.resolve(g.name).to_owned();
            }
            Some(HeapObj::Ref(tid)) => {
                if let Some(HeapObj::Glob(g)) = vm.heap.get(*tid) {
                    if g.name != SymId::EMPTY {
                        return vm.interner.resolve(g.name).to_owned();
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(vname) = infer_fh_arg_var_name(vm, 0) {
        return vname;
    }
    if let Some(vname) = infer_uninit_print_arg_name(vm, 0) {
        return vname;
    }
    fh_arg.to_perl_string(&vm.heap, &vm.interner).into_owned()
}

#[inline(never)]
fn infer_fh_arg_var_name(vm: &Vm, arg_idx: usize) -> Option<String> {
    use crate::bytecode::{GlobalSigil, Op};
    let frame = vm.frames.last()?;
    let sub = vm.subs.get(frame.func_id as usize)?;
    let call_ip = frame.ip.saturating_sub(1).min(sub.ops.len());
    let scan_start = call_ip.saturating_sub(32);
    let mut clear_ip = scan_start;
    for k in (scan_start..call_ip).rev() {
        if matches!(sub.ops[k], Op::ClearList) {
            clear_ip = k + 1;
            break;
        }
    }
    let mut push_count = 0usize;
    let mut target_push_ip = None;
    let mut src_reg = None;
    for k in clear_ip..call_ip {
        match sub.ops[k] {
            Op::PushList { src } => {
                if push_count == arg_idx {
                    target_push_ip = Some(k);
                    src_reg = Some(src);
                    break;
                }
                push_count += 1;
            }
            Op::PushListFlatten { .. } => return None,
            _ => {}
        }
    }
    let push_ip = target_push_ip?;
    let mut reg = src_reg?;
    let back_start = push_ip.saturating_sub(8);
    for k in (back_start..push_ip).rev() {
        match sub.ops[k] {
            Op::GetGlobalContainer { dst, sigil: GlobalSigil::Scalar, pkg, name }
            | Op::LoadGlobal { dst, sigil: GlobalSigil::Scalar, pkg, name }
                if dst == reg =>
            {
                let n = vm.interner.resolve(name);
                if pkg == SymId::MAIN || pkg == frame.package {
                    return Some(format!("${}", n));
                }
                return Some(format!("${}::{}", vm.interner.resolve(pkg), n));
            }
            Op::Move { dst, src }
            | Op::LoadCell { dst, cell: src }
            | Op::MakeRef { dst, src }
                if dst == reg =>
            {
                reg = src;
            }
            _ => {}
        }
    }
    if let Some(names) = sub.local_var_names.as_deref() {
        if let Some((_, n)) = names.iter().rev().find(|(r, _)| *r == reg) {
            return Some(format!("${}", n));
        }
    }
    None
}

#[inline(never)]
fn check_open_handle_conflict(vm: &Vm, fh_arg: Value) -> VmResult<()> {
    if let Some(io_id) = resolve_io_id_ext(vm, fh_arg) {
        if matches!(vm.heap.get(io_id), Some(HeapObj::Io(io)) if matches!(io.inner, IoInner::DirRead(_, _))) {
            let name = infer_fh_conflict_name(vm, fh_arg);
            return Err(vm.err_at_cur_parts(
                "Cannot open ",
                &name,
                " as a filehandle: it is already open as a dirhandle",
            ));
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn check_opendir_handle_conflict(vm: &Vm, fh_arg: Value) -> VmResult<()> {
    if let Some(io_id) = resolve_io_id_ext(vm, fh_arg) {
        if matches!(
            vm.heap.get(io_id),
            Some(HeapObj::Io(io)) if !matches!(io.inner, IoInner::DirRead(_, _) | IoInner::Closed)
        ) {
            let name = infer_fh_conflict_name(vm, fh_arg);
            return Err(vm.err_at_cur_parts(
                "Cannot open ",
                &name,
                " as a dirhandle: it is already open as a filehandle",
            ));
        }
    }
    Ok(())
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
#[inline(never)]
fn validate_pipe_fh_arg(vm: &Vm, a: Value) -> VmResult<()> {
    if a.is_undef() {
        return Err(vm.err_at("Bad symbol for filehandle"));
    }
    if let Some((_, 0)) = a.as_small_str() {
        return Err(vm.err_at("Bad symbol for filehandle"));
    }
    if let Some(id) = a.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::Str(s)) if s.is_empty() => {
                return Err(vm.err_at("Bad symbol for filehandle"));
            }
            Some(HeapObj::LvalueElem { container, key, is_hash: false }) if key.is_undef() => {
                if matches!(
                    vm.heap.get(*container),
                    Some(HeapObj::ScalarCell(inner)) if inner.is_undef()
                ) && vm.heap.rc_of(*container) <= 2
                {
                    return Err(vm.err_at("Bad symbol for filehandle"));
                }
            }
            Some(HeapObj::Ref(tid)) => {
                if let Some(HeapObj::ScalarCell(inner)) = vm.heap.get(*tid) {
                    if inner.is_defined(&vm.heap)
                        && !matches!(
                            inner.as_heap().and_then(|i| vm.heap.get(i)),
                            Some(HeapObj::Io(_) | HeapObj::Glob(_))
                        )
                    {
                        return Err("Not a GLOB reference\n".to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn builtin_dump(vm: &mut Vm, args: &[Value]) -> VmResult<Value> {
    if let Some(&lbl_val) = args.first() {
        let lbl = lbl_val.to_perl_string(&vm.heap, &vm.interner);
        return Err(vm.err_at_cur_parts("Can't find label ", &lbl, ""));
    }
    match vm.sysops.abort() {
        Ok(()) => Ok(Value::UNDEF),
        Err(e) => {
            set_os_errno(vm, e.errno());
            Err(vm.err_at(&e.message))
        }
    }
}

#[inline(never)]
fn extract_version_components(vm: &mut Vm, val: Value) -> Option<Vec<u64>> {
    let tid = val.as_blessable_or_target(&vm.heap)?;
    let pkg = vm.heap.blessed(tid)?;
    if vm.interner.resolve(pkg) != "version" {
        return None;
    }
    let v_str = match vm.heap.get(tid) {
        Some(HeapObj::Hash(h)) => h.get("v").map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())?,
        _ => return None,
    };
    let s = v_str.strip_prefix('v').unwrap_or(&v_str);
    let mut nums = Vec::new();
    for part in s.split('.') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Ok(n) = p.parse::<u64>() {
            nums.push(n);
        } else {
            return None;
        }
    }
    if nums.is_empty() { None } else { Some(nums) }
}

#[inline(never)]
fn arg_to_pathname_tainted(vm: &mut Vm, val: Value) -> VmResult<(String, bool)> {
    if !vm.overloads.is_empty() && vm.is_overloaded(val) {
        vm.overload_to_perl_string_tainted_cold(val)
    } else {
        let t = vm.taint_mode != 0 && vm.is_value_tainted(val);
        Ok((val.to_perl_string(&vm.heap, &vm.interner).into_owned(), t))
    }
}

#[inline(never)]
fn arg_to_f64_tainted(vm: &mut Vm, val: Value) -> VmResult<(f64, bool)> {
    if !vm.overloads.is_empty() && vm.is_overloaded(val) {
        vm.overload_to_f64_tainted(val)
    } else {
        let t = vm.taint_mode != 0 && vm.is_value_tainted(val);
        Ok((val.to_f64(&vm.heap), t))
    }
}

#[inline(never)]
fn split_regex_count(
    vm: &mut Vm,
    rx: &crate::regex_engine::CompiledRegex,
    text: &str,
    limit: i64,
    mctx: &mut crate::regex_engine::MatchContext,
) -> VmResult<usize> {
    if text.is_empty() {
        return Ok(0);
    }
    if rx.pattern.is_empty() {
        let mut n_chars = 0usize;
        let max_needed = if limit > 0 { limit as usize } else { usize::MAX };
        for _ in text.chars() {
            vm.charge_mctx_steps(1)?;
            n_chars += 1;
            if limit > 0 && n_chars >= max_needed {
                break;
            }
        }
        return Ok(if limit == 0 {
            n_chars
        } else if limit < 0 {
            n_chars.saturating_add(1)
        } else {
            n_chars.saturating_add(1).min(limit as usize)
        });
    }
    let mut total_parts = 0usize;
    let mut trailing_empty = 0usize;
    let mut field_start = 0usize;
    let mut search_pos = 0usize;
    let max_parts = if limit > 0 { limit as usize } else { usize::MAX };

    while total_parts + 1 < max_parts && search_pos <= text.len() {
        vm.charge_mctx_steps(1)?;
        if mctx.budget.is_exhausted() {
            break;
        }
        let Some(m) = rx.find_from_with_ctx(text, search_pos, mctx) else {
            if let Some(err) = mctx.oom_error.take() {
                return Err(err);
            }
            break;
        };
        if m.full_span.0 == m.full_span.1 && m.full_span.0 == field_start {
            if search_pos >= text.len() {
                break;
            }
            search_pos += text[search_pos..]
                .chars()
                .next()
                .map(|c| c.len_utf8())
                .unwrap_or(1);
            continue;
        }
        total_parts = total_parts.saturating_add(1);
        if m.full_span.0 == field_start {
            trailing_empty = trailing_empty.saturating_add(1);
        } else {
            trailing_empty = 0;
        }
        for cap in &m.captures {
            vm.charge_mctx_steps(1)?;
            total_parts = total_parts.saturating_add(1);
            match *cap {
                None => trailing_empty = trailing_empty.saturating_add(1),
                Some((cs, ce)) if cs == ce => trailing_empty = trailing_empty.saturating_add(1),
                Some(_) => trailing_empty = 0,
            }
        }
        field_start = m.full_span.1;
        if m.full_span.1 == m.full_span.0 {
            if m.full_span.1 >= text.len() {
                break;
            }
            search_pos = m.full_span.1
                + text[m.full_span.1..]
                    .chars()
                    .next()
                    .map(|c| c.len_utf8())
                    .unwrap_or(1);
        } else {
            search_pos = m.full_span.1;
        }
    }

    if field_start <= text.len() {
        total_parts = total_parts.saturating_add(1);
        if field_start == text.len() {
            trailing_empty = trailing_empty.saturating_add(1);
        } else {
            trailing_empty = 0;
        }
    }

    if limit == 0 {
        total_parts = total_parts.saturating_sub(trailing_empty);
    }
    Ok(total_parts)
}

#[inline(never)]
fn split_regex_spans(
    vm: &mut Vm,
    rx: &crate::regex_engine::CompiledRegex,
    text: &str,
    limit: i64,
    mctx: &mut crate::regex_engine::MatchContext,
    max_parts_cap: usize,
    max_str_bytes: usize,
) -> VmResult<Vec<Option<(usize, usize)>>> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if rx.pattern.is_empty() {
        let max_parts = if limit > 0 { limit as usize } else { usize::MAX };
        let mut parts = Vec::new();
        let mut pos = 0usize;
        while parts.len() + 1 < max_parts && pos < text.len() {
            vm.charge_mctx_steps(1)?;
            if parts.len() >= max_parts_cap {
                return Err("Out of memory during array extend\n".to_owned());
            }
            let Some(ch) = text[pos..].chars().next() else {
                break;
            };
            let next = pos + ch.len_utf8();
            parts.push(Some((pos, next)));
            pos = next;
        }
        if pos < text.len() {
            if parts.len() >= max_parts_cap {
                return Err("Out of memory during array extend\n".to_owned());
            }
            let tail = text.len() - pos;
            if tail > 6 && tail > max_str_bytes {
                return Err("Out of memory: heap byte limit exceeded\n".to_owned());
            }
            parts.push(Some((pos, text.len())));
        } else if limit < 0 || (limit > 0 && parts.len() < limit as usize) {
            if parts.len() >= max_parts_cap {
                return Err("Out of memory during array extend\n".to_owned());
            }
            parts.push(Some((text.len(), text.len())));
        }
        return Ok(parts);
    }
    let mut parts: Vec<Option<(usize, usize)>> = Vec::new();
    let mut str_bytes: usize = 0;
    let mut field_start = 0usize;
    let mut search_pos = 0usize;
    let max_parts = if limit > 0 { limit as usize } else { usize::MAX };

    while parts.len() + 1 < max_parts && search_pos <= text.len() {
        vm.charge_mctx_steps(1)?;
        if mctx.budget.is_exhausted() {
            break;
        }
        let Some(m) = rx.find_from_with_ctx(text, search_pos, mctx) else {
            if let Some(err) = mctx.oom_error.take() {
                return Err(err);
            }
            break;
        };
        if m.full_span.0 == m.full_span.1 && m.full_span.0 == field_start {
            // Zero-width match at start of string or immediately after a non-empty match:
            // advance past one character without splitting here.
            if search_pos >= text.len() {
                break;
            }
            search_pos += text[search_pos..]
                .chars()
                .next()
                .map(|c| c.len_utf8())
                .unwrap_or(1);
            continue;
        }
        if parts.len().saturating_add(1 + m.captures.len()) > max_parts_cap {
            return Err("Out of memory during array extend\n".to_owned());
        }
        let flen = m.full_span.0.saturating_sub(field_start);
        if flen > 6 {
            str_bytes = str_bytes.saturating_add(flen);
            if str_bytes > max_str_bytes {
                return Err("Out of memory: heap byte limit exceeded\n".to_owned());
            }
        }
        parts.push(Some((field_start, m.full_span.0)));
        for cap in &m.captures {
            vm.charge_mctx_steps(1)?;
            if let Some((cs, ce)) = *cap {
                let clen = ce.saturating_sub(cs);
                if clen > 6 {
                    str_bytes = str_bytes.saturating_add(clen);
                    if str_bytes > max_str_bytes {
                        return Err("Out of memory: heap byte limit exceeded\n".to_owned());
                    }
                }
                parts.push(Some((cs, ce)));
            } else {
                parts.push(None);
            }
        }
        field_start = m.full_span.1;
        if m.full_span.1 == m.full_span.0 {
            if m.full_span.1 >= text.len() {
                break;
            }
            search_pos = m.full_span.1
                + text[m.full_span.1..]
                    .chars()
                    .next()
                    .map(|c| c.len_utf8())
                    .unwrap_or(1);
        } else {
            search_pos = m.full_span.1;
        }
    }

    if field_start <= text.len() {
        if parts.len() >= max_parts_cap {
            return Err("Out of memory during array extend\n".to_owned());
        }
        let tlen = text.len().saturating_sub(field_start);
        if tlen > 6 {
            str_bytes = str_bytes.saturating_add(tlen);
            if str_bytes > max_str_bytes {
                return Err("Out of memory: heap byte limit exceeded\n".to_owned());
            }
        }
        parts.push(Some((field_start, text.len())));
    }

    if limit == 0 {
        while match parts.last() {
            Some(None) => true,
            Some(Some((s, e))) => s == e,
            None => false,
        } {
            parts.pop();
        }
    }
    Ok(parts)
}

#[inline(never)]
fn eval_hint_pragma_at_callsite(
    vm: &Vm,
    default_initial: bool,
    classify_begin: impl Fn(&crate::bytecode::CompiledSub) -> Option<bool>,
) -> bool {
    let (func_id, ip) = vm.current_callsite_key();
    let Some(sub) = vm.subs.get(func_id as usize) else {
        return default_initial;
    };
    if sub.hint_ranges.len() <= 1 {
        return default_initial;
    }
    let ip_op = ip.saturating_sub(1) as u32;
    // Collect candidate BEGIN subs from the same file matching the pragma.
    let mut begin_events: Vec<(u32, u32, bool)> = Vec::new();
    for b in &vm.subs {
        if b.id > sub.id && b.file == sub.file {
            if let Some(new_state) = classify_begin(b) {
                let prev_slot = b.hint_ranges.first().map(|&(_, s)| s).unwrap_or(0);
                let line = b.lines.iter().copied().find(|&l| l > 0).unwrap_or(0);
                begin_events.push((prev_slot, line, new_state));
            }
        }
    }
    if begin_events.is_empty() {
        return default_initial;
    }
    // Walk sub.hint_ranges to assign a state to each hint slot.
    let init_slot = sub.hint_ranges[0].1;
    let init_state = if begin_events[0].2 == default_initial {
        !default_initial
    } else {
        default_initial
    };
    let mut slot_states: Vec<(u32, bool)> = vec![(init_slot, init_state)];
    let mut cur_slot = init_slot;
    let mut cur_state = init_state;
    let mut used = vec![false; begin_events.len()];
    for &(pc, slot) in sub.hint_ranges.iter().skip(1) {
        if let Some(&(_, st)) = slot_states.iter().find(|&&(s, _)| s == slot) {
            cur_slot = slot;
            cur_state = st;
            continue;
        }
        let pc_idx = (pc as usize).min(sub.lines.len());
        let prev_line = sub.lines[..pc_idx]
            .iter()
            .rev()
            .copied()
            .find(|&l| l > 0)
            .unwrap_or(0);
        let next_line = sub.lines[pc_idx..]
            .iter()
            .copied()
            .find(|&l| l > 0)
            .unwrap_or(u32::MAX);
        let mut next_state = cur_state;
        for (idx, &(b_prev_slot, b_line, b_state)) in begin_events.iter().enumerate() {
            if !used[idx]
                && b_prev_slot == cur_slot
                && (b_line == 0 || (b_line >= prev_line && b_line <= next_line))
            {
                used[idx] = true;
                next_state = b_state;
                break;
            }
        }
        slot_states.push((slot, next_state));
        cur_slot = slot;
        cur_state = next_state;
    }
    let active_slot = sub
        .hint_ranges
        .iter()
        .rev()
        .find(|&&(pc, _)| pc <= ip_op)
        .map(|&(_, s)| s)
        .unwrap_or(init_slot);
    slot_states
        .iter()
        .find(|&&(s, _)| s == active_slot)
        .map(|&(_, st)| st)
        .unwrap_or(init_state)
}

#[inline(never)]
fn is_cur_bytes_mode(vm: &Vm) -> bool {
    let (func_id, ip_op) = vm.current_callsite_key();
    let Some(sub) = vm.subs.get(func_id as usize) else {
        return false;
    };
    if !sub.uses_bytes {
        return false;
    }
    if !sub.hint_ranges.is_empty() {
        let ip_u32 = ip_op.saturating_sub(1) as u32;
        if let Some(&(_, slot)) = sub.hint_ranges.iter().rev().find(|&&(pc, _)| pc <= ip_u32) {
            if let Some(&(h_bits, _)) = vm.hint_snapshots.get(slot as usize) {
                return (h_bits & 0x0008) != 0;
            }
        }
        return false;
    }
    true
}

#[cold]
#[inline(never)]
fn is_internal_warnings_off(vm: &Vm) -> bool {
    if let Some(wb) = vm.current_frame_hint_str("__perlrs_warn_bits") {
        let bytes = wb.as_bytes();
        // In Perl 5.34.1 warnings.pm, 'internal' is bit offset 48 (byte 6, bit 0 = 0x01).
        if !bytes.is_empty() && (bytes.get(6).copied().unwrap_or(0) & 0x01) == 0 {
            return true;
        }
    }
    let warn_sym = vm.interner.get("warnings");
    let Some(wsym) = warn_sym else {
        return false;
    };
    eval_hint_pragma_at_callsite(vm, false, |b| {
        for op in &b.ops {
            if let crate::bytecode::Op::UseModule {
                negated,
                mod_sym,
                has_args,
            } = *op
            {
                if mod_sym == wsym {
                    if !has_args
                        || b.const_strs
                            .iter()
                            .any(|s| matches!(s.as_str(), "internal" | "all"))
                    {
                        return Some(negated);
                    }
                }
            }
        }
        None
    })
}

#[cold]
#[inline(never)]
fn warn_each_after_insert(vm: &mut Vm) {
    if is_internal_warnings_off(vm) {
        return;
    }
    let msg = vm.err_at(
        "Use of each() on hash after insertion without resetting hash iterator results in undefined behavior",
    );
    let saved_list = std::mem::take(&mut vm.list_buf);
    let saved_lw = vm.list_written;
    let _ = vm.emit_runtime_warning(msg);
    vm.list_buf = saved_list;
    vm.list_written = saved_lw;
}

#[cold]
#[inline(never)]
fn is_syscalls_warnings_off(vm: &Vm) -> bool {
    if let Some(wb) = vm.current_frame_hint_str("__perlrs_warn_bits") {
        // In Perl 5.34.1 warnings.pm, 'syscalls' is bit offset 114 (byte 14, bit 2 = 0x04).
        let b14 = wb.chars().nth(14).map(|c| c as u8).unwrap_or(0);
        if !wb.is_empty() && (b14 & 0x04) == 0 {
            return true;
        }
    }
    let warn_sym = vm.interner.get("warnings");
    let Some(wsym) = warn_sym else {
        return false;
    };
    eval_hint_pragma_at_callsite(vm, false, |b| {
        for op in &b.ops {
            if let crate::bytecode::Op::UseModule {
                negated,
                mod_sym,
                has_args,
            } = *op
            {
                if mod_sym == wsym {
                    if !has_args
                        || b.const_strs
                            .iter()
                            .any(|s| matches!(s.as_str(), "syscalls" | "io" | "all"))
                    {
                        return Some(negated);
                    }
                }
            }
        }
        None
    })
}

#[inline(never)]
fn check_embedded_nul(vm: &mut Vm, op: &str, kind: &str, path: &str) -> bool {
    if !path.contains('\0') {
        return false;
    }
    set_os_errno(vm, 2); // ENOENT
    if !is_syscalls_warnings_off(vm) {
        let escaped = path.replace('\0', "\\0");
        let msg = format!(
            "Invalid \\0 character in {} for {}: {} at {} line {}.\n",
            kind,
            op,
            escaped,
            vm.current_file(),
            vm.current_line()
        );
        let _ = vm.emit_runtime_warning(msg);
    }
    true
}

#[cold]
#[inline(never)]
fn parse_simple_pipe_cmd(raw: &str, sysops: &dyn SysOps) -> Option<(String, Vec<String>)> {
    let s = raw.trim_matches(|c| c == ' ' || c == '\t');
    if s.is_empty() || s.contains('\n') || s.contains('\r') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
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
                b'|' | b'&' | b';' | b'<' | b'>' | b'(' | b')' | b'$' | b'`' | b'\\' | b'*'
                | b'?' | b'[' | b']' | b'{' | b'}' | b'~' | b'#' | b'=' | b'!' => {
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
    if !sysops.is_file(std::path::Path::new(&prog)) {
        return None;
    }
    Some((prog, tokens))
}

#[cold]
#[inline(never)]
fn build_perl_command_req(
    cmd: &str,
    env_overrides: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    stdin: StdioMode,
    stdout: StdioMode,
    stderr: StdioMode,
) -> CommandSpawnRequest {
    let has_shell_meta = cmd.bytes().any(|b| {
        matches!(
            b,
            b'$' | b'&' | b'*' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b';' | b'\'' | b'"'
                | b'\\' | b'|' | b'<' | b'>' | b'?' | b'`' | b'~' | b'\n' | b'='
        )
    });
    if has_shell_meta {
        CommandSpawnRequest {
            program: "sh".to_owned(),
            args: vec!["-c".to_owned(), cmd.to_owned()],
            cwd: None,
            env_overrides,
            stdin,
            stdout,
            stderr,
        }
    } else {
        let mut parts = cmd.split_whitespace();
        let prog = parts.next().unwrap_or("").to_owned();
        let args = parts.map(str::to_owned).collect();
        CommandSpawnRequest {
            program: prog,
            args,
            cwd: None,
            env_overrides,
            stdin,
            stdout,
            stderr,
        }
    }
}

#[cfg(test)]
mod coreamp_dispatch_tests {
    use super::*;

    #[test]
    fn non_ampable_core_subs_report_cannot_be_called_directly() {
        let mut vm = Vm::new();
        for kw in [
            "chdir", "chomp", "chop", "defined", "delete", "eof", "exec", "exists", "lstat",
            "split", "stat", "system", "truncate", "unlink",
        ] {
            let err = dispatch_core_sub(&mut vm, kw, vec![], Context::Scalar).unwrap_err();
            assert!(
                err.contains(&format!("&CORE::{} cannot be called directly", kw)),
                "unexpected error for {}: {}",
                kw,
                err
            );
        }
    }

    #[test]
    fn core_sub_proto_arity_before_type_and_exact_messages() {
        let mut vm = Vm::new();
        // Arity checked BEFORE arg type (e.g., read with 5 scalar args -> Too many arguments, not Type of arg 2)
        let e1 = dispatch_core_sub(
            &mut vm,
            "read",
            vec![Value::ONE, Value::ONE, Value::ONE, Value::ONE, Value::ONE],
            Context::Scalar,
        )
        .unwrap_err();
        assert!(e1.starts_with("Too many arguments for read at "), "got: {}", e1);

        let e2 = dispatch_core_sub(&mut vm, "read", vec![Value::ONE, Value::ONE], Context::Scalar)
            .unwrap_err();
        assert!(e2.starts_with("Not enough arguments for read at "), "got: {}", e2);

        let e3 = dispatch_core_sub(
            &mut vm,
            "read",
            vec![Value::ONE, Value::ONE, Value::ONE, Value::ONE],
            Context::Scalar,
        )
        .unwrap_err();
        assert!(
            e3.starts_with("Type of arg 2 to &CORE::read must be scalar reference at "),
            "got: {}",
            e3
        );

        let e4 = dispatch_core_sub(&mut vm, "tie", vec![Value::ONE, Value::ONE], Context::Scalar)
            .unwrap_err();
        assert!(
            e4.starts_with("Type of arg 1 to &CORE::tie must be reference to one of [$@%*] at "),
            "got: {}",
            e4
        );

        let e5 = dispatch_core_sub(&mut vm, "undef", vec![Value::ONE, Value::ONE], Context::Scalar)
            .unwrap_err();
        assert!(
            e5.starts_with("Too many arguments for undef operator at "),
            "got: {}",
            e5
        );

        let e6 = dispatch_core_sub(&mut vm, "pos", vec![Value::ONE], Context::Scalar).unwrap_err();
        assert!(
            e6.starts_with("Type of arg 1 to &CORE::pos must be scalar reference at "),
            "got: {}",
            e6
        );

        let e7 = dispatch_core_sub(&mut vm, "keys", vec![Value::ONE], Context::Scalar).unwrap_err();
        assert!(
            e7.starts_with("Type of arg 1 to &CORE::keys must be hash or array reference at "),
            "got: {}",
            e7
        );

        let e8 = dispatch_core_sub(&mut vm, "select", vec![Value::ONE, Value::ONE], Context::Scalar)
            .unwrap_err();
        assert!(
            e8.starts_with("Not enough arguments for select system call at "),
            "got: {}",
            e8
        );

        let e9 = dispatch_core_sub(
            &mut vm,
            "select",
            vec![Value::ONE, Value::ONE, Value::ONE, Value::ONE, Value::ONE],
            Context::Scalar,
        )
        .unwrap_err();
        assert!(
            e9.starts_with("Too many arguments for select system call at "),
            "got: {}",
            e9
        );
    }

    #[test]
    fn core_sub_implied_underscore_and_list_context() {
        let mut vm = Vm::new();
        let neg = Value::from_i48_unchecked(-5);
        vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, neg);
        let r = dispatch_core_sub(&mut vm, "abs", vec![], Context::Scalar).expect("abs");
        assert_eq!(r.to_i64(&vm.heap), 5);

        let sv = vm.heap.alloc_str("abcd".to_owned());
        vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, sv);
        vm.heap.release(sv);
        let fmt = vm.heap.alloc_str("H*".to_owned());
        let ur = dispatch_core_sub(&mut vm, "unpack", vec![fmt], Context::Scalar).expect("unpack");
        assert_eq!(ur.to_perl_string(&vm.heap, &vm.interner), "61626364");
        vm.heap.release(fmt);
        vm.heap.release(ur);

        // closedir returns undef on unknown handle
        let foo = vm.heap.alloc_str("foo".to_owned());
        let cr = dispatch_core_sub(&mut vm, "closedir", vec![foo], Context::Scalar).expect("closedir");
        assert!(cr.is_undef());
        vm.heap.release(foo);
    }

    #[test]
    fn math_builtins_dispatch_specific_overload_and_tied_underscore_once() {
        let mut vm = Vm::new();

        // Package OvMath with dedicated overloads for int, abs, sqrt, sin, cos, exp, log, atan2, <>
        let pkg = vm.interner.intern("OvMath");
        fn ov_num(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
            Ok(Value::from_f64(-9.75))
        }
        fn ov_int(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
            Ok(Value::from_i48_unchecked(111))
        }
        fn ov_abs(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
            Ok(Value::from_i48_unchecked(222))
        }
        fn ov_sqrt(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
            Ok(Value::from_i48_unchecked(333))
        }
        fn ov_sin(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
            Ok(Value::from_i48_unchecked(444))
        }
        fn ov_cos(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
            Ok(Value::from_i48_unchecked(555))
        }
        fn ov_exp(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
            Ok(Value::from_i48_unchecked(666))
        }
        fn ov_log(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
            Ok(Value::from_i48_unchecked(777))
        }
        fn ov_atan2(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
            let swapped = args.get(2).is_some_and(|v| v.is_truthy(&vm.heap));
            Ok(Value::from_i48_unchecked(if swapped { 889 } else { 888 }))
        }
        fn ov_readline(vm: &mut Vm, _args: Vec<Value>, ctx: Context) -> VmResult<Value> {
            if ctx == Context::List {
                vm.list_buf.clear();
                vm.list_buf.push(vm.heap.alloc_str("L1".to_owned()));
                vm.list_buf.push(vm.heap.alloc_str("L2".to_owned()));
                vm.list_written = true;
                Ok(Value::from_i48_unchecked(2))
            } else {
                Ok(vm.heap.alloc_str("S1".to_owned()))
            }
        }

        for (mname, op, f) in [
            ("ov_num", "0+", ov_num as crate::vm::NativeFn),
            ("ov_int", "int", ov_int as crate::vm::NativeFn),
            ("ov_abs", "abs", ov_abs as crate::vm::NativeFn),
            ("ov_sqrt", "sqrt", ov_sqrt as crate::vm::NativeFn),
            ("ov_sin", "sin", ov_sin as crate::vm::NativeFn),
            ("ov_cos", "cos", ov_cos as crate::vm::NativeFn),
            ("ov_exp", "exp", ov_exp as crate::vm::NativeFn),
            ("ov_log", "log", ov_log as crate::vm::NativeFn),
            ("ov_atan2", "atan2", ov_atan2 as crate::vm::NativeFn),
            ("ov_readline", "<>", ov_readline as crate::vm::NativeFn),
        ] {
            let msym = vm.interner.intern(mname);
            vm.register_native_sub(pkg, msym, f);
            let h = vm.heap.alloc_str(mname.to_owned());
            vm.set_overload(pkg, op.to_owned(), h);
            vm.heap.release(h);
        }

        let arr_id = vm.heap.alloc(HeapObj::Array(Vec::new()));
        vm.heap.set_blessed(arr_id, Some(pkg));
        let obj = vm.heap.alloc_ref(arr_id);
        vm.heap.release_id(arr_id);

        assert_eq!(call_builtin(&mut vm, BuiltinId::Int, vec![obj], None, Context::Scalar).expect("int").to_i64(&vm.heap), 111);
        assert_eq!(call_builtin(&mut vm, BuiltinId::Abs, vec![obj], None, Context::Scalar).expect("abs").to_i64(&vm.heap), 222);
        assert_eq!(call_builtin(&mut vm, BuiltinId::Sqrt, vec![obj], None, Context::Scalar).expect("sqrt").to_i64(&vm.heap), 333);
        assert_eq!(call_builtin(&mut vm, BuiltinId::Sin, vec![obj], None, Context::Scalar).expect("sin").to_i64(&vm.heap), 444);
        assert_eq!(call_builtin(&mut vm, BuiltinId::Cos, vec![obj], None, Context::Scalar).expect("cos").to_i64(&vm.heap), 555);
        assert_eq!(call_builtin(&mut vm, BuiltinId::Exp, vec![obj], None, Context::Scalar).expect("exp").to_i64(&vm.heap), 666);
        assert_eq!(call_builtin(&mut vm, BuiltinId::Log, vec![obj], None, Context::Scalar).expect("log").to_i64(&vm.heap), 777);
        assert_eq!(call_builtin(&mut vm, BuiltinId::Atan2, vec![obj, Value::ONE], None, Context::Scalar).expect("atan2").to_i64(&vm.heap), 888);
        assert_eq!(call_builtin(&mut vm, BuiltinId::Atan2, vec![Value::ONE, obj], None, Context::Scalar).expect("atan2").to_i64(&vm.heap), 889);

        let rls = dispatch_core_sub(&mut vm, "readline", vec![obj], Context::Scalar).expect("readline");
        assert_eq!(rls.to_perl_string(&vm.heap, &vm.interner), "S1");
        vm.heap.release(rls);
        let rll = dispatch_core_sub(&mut vm, "readline", vec![obj], Context::List).expect("readline");
        assert_eq!(rll.to_i64(&vm.heap), 2);
        assert_eq!(vm.list_buf.len(), 2);
        assert_eq!(vm.list_buf[0].to_perl_string(&vm.heap, &vm.interner), "L1");
        assert_eq!(vm.list_buf[1].to_perl_string(&vm.heap, &vm.interner), "L2");

        // Fallback to 0+ when fallback is undef
        let fb_pkg = vm.interner.intern("OvFb");
        let fb_msym = vm.interner.intern("ov_num");
        vm.register_native_sub(fb_pkg, fb_msym, ov_num);
        let fb_h = vm.heap.alloc_str("ov_num".to_owned());
        vm.set_overload(fb_pkg, "0+".to_owned(), fb_h);
        vm.heap.release(fb_h);
        let fb_aid = vm.heap.alloc(HeapObj::Array(Vec::new()));
        vm.heap.set_blessed(fb_aid, Some(fb_pkg));
        let fb_obj = vm.heap.alloc_ref(fb_aid);
        vm.heap.release_id(fb_aid);
        assert_eq!(call_builtin(&mut vm, BuiltinId::Int, vec![fb_obj], None, Context::Scalar).expect("int").to_i64(&vm.heap), -9);
        assert_eq!(call_builtin(&mut vm, BuiltinId::Abs, vec![fb_obj], None, Context::Scalar).expect("abs").to_f64(&vm.heap), 9.75);

        // fallback => 0 rejects unimplemented ops
        let nf_pkg = vm.interner.intern("OvNoFb");
        let nf_msym = vm.interner.intern("ov_num");
        vm.register_native_sub(nf_pkg, nf_msym, ov_num);
        let nf_h = vm.heap.alloc_str("ov_num".to_owned());
        vm.set_overload(nf_pkg, "0+".to_owned(), nf_h);
        vm.heap.release(nf_h);
        vm.set_overload(nf_pkg, "fallback".to_owned(), Value::ZERO);
        let nf_aid = vm.heap.alloc(HeapObj::Array(Vec::new()));
        vm.heap.set_blessed(nf_aid, Some(nf_pkg));
        let nf_obj = vm.heap.alloc_ref(nf_aid);
        vm.heap.release_id(nf_aid);
        let err_int = call_builtin(&mut vm, BuiltinId::Int, vec![nf_obj], None, Context::Scalar).unwrap_err();
        assert!(err_int.contains("Operation \"int\": no method found"), "got: {}", err_int);
        let err_atan = call_builtin(&mut vm, BuiltinId::Atan2, vec![nf_obj, Value::ONE], None, Context::Scalar).unwrap_err();
        assert!(err_atan.contains("Operation \"atan2\": no method found"), "got: {}", err_atan);

        // nomethod receives op string
        let nm_pkg = vm.interner.intern("OvNm");
        fn ov_nm(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
            let op_s = args.get(3).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
            Ok(vm.heap.alloc_str(format!("nm:{}", op_s)))
        }
        let nm_msym = vm.interner.intern("ov_nm");
        vm.register_native_sub(nm_pkg, nm_msym, ov_nm);
        let nm_h = vm.heap.alloc_str("ov_nm".to_owned());
        vm.set_overload(nm_pkg, "nomethod".to_owned(), nm_h);
        vm.heap.release(nm_h);
        let nm_aid = vm.heap.alloc(HeapObj::Array(Vec::new()));
        vm.heap.set_blessed(nm_aid, Some(nm_pkg));
        let nm_obj = vm.heap.alloc_ref(nm_aid);
        vm.heap.release_id(nm_aid);
        let nm_abs = call_builtin(&mut vm, BuiltinId::Abs, vec![nm_obj], None, Context::Scalar).expect("abs");
        assert_eq!(nm_abs.to_perl_string(&vm.heap, &vm.interner), "nm:abs");
        vm.heap.release(nm_abs);
        let nm_at = call_builtin(&mut vm, BuiltinId::Atan2, vec![nm_obj, Value::ONE], None, Context::Scalar).expect("atan2");
        assert_eq!(nm_at.to_perl_string(&vm.heap, &vm.interner), "nm:atan2");
        vm.heap.release(nm_at);

        // Tied $_ calls FETCH once for implicit int/abs and &CORE::int/&CORE::abs
        let tie_pkg = vm.interner.intern("TiedOv");
        fn tied_fetch(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
            let Some(aid) = args.first().and_then(|v| v.as_blessable_or_target(&vm.heap)) else {
                return Ok(Value::UNDEF);
            };
            let cur = match vm.heap.get(aid) {
                Some(HeapObj::Array(elems)) => elems[0].to_i64(&vm.heap),
                _ => 0,
            };
            let ret = if let Some(HeapObj::Array(elems)) = vm.heap.get_mut(aid) {
                elems[0] = Value::from_i48_unchecked(cur + 1);
                elems[1]
            } else {
                Value::UNDEF
            };
            vm.heap.retain(ret);
            Ok(ret)
        }
        vm.register_native_sub(tie_pkg, SymId::FETCH, tied_fetch);
        vm.heap.retain(obj);
        let tie_aid = vm.heap.alloc(HeapObj::Array(vec![Value::ZERO, obj]));
        vm.heap.set_blessed(tie_aid, Some(tie_pkg));
        let tie_obj = vm.heap.alloc_ref(tie_aid);
        vm.heap.release_id(tie_aid);
        let ucid = vm.underscore_cell;
        vm.set_tied_scalar(ucid, tie_obj);

        assert_eq!(call_builtin(&mut vm, BuiltinId::Int, vec![], None, Context::Scalar).expect("int").to_i64(&vm.heap), 111);
        assert_eq!(call_builtin(&mut vm, BuiltinId::Abs, vec![], None, Context::Scalar).expect("abs").to_i64(&vm.heap), 222);
        assert_eq!(dispatch_core_sub(&mut vm, "int", vec![], Context::Scalar).expect("int").to_i64(&vm.heap), 111);
        assert_eq!(dispatch_core_sub(&mut vm, "abs", vec![], Context::Scalar).expect("abs").to_i64(&vm.heap), 222);
        let fetches = match vm.heap.get(tie_aid) {
            Some(HeapObj::Array(elems)) => elems[0].to_i64(&vm.heap),
            _ => -1,
        };
        assert_eq!(fetches, 4, "FETCH must be called exactly once per op");

        vm.remove_tied_scalar(ucid);
        vm.heap.release(tie_obj);
        vm.heap.release(obj);
        vm.heap.release(fb_obj);
        vm.heap.release(nf_obj);
        vm.heap.release(nm_obj);
    }
}
