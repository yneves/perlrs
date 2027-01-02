#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(not(target_arch = "wasm32"))]
use std::net::{Ipv4Addr, Shutdown};
use std::path::Path;
#[cfg(not(target_arch = "wasm32"))]
use std::rc::Rc;
#[cfg(not(target_arch = "wasm32"))]
use crate::platform::PortableAtomicI64;
use crate::platform::PortableAtomicU64;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Condvar;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::builtins::{
    pack_sockaddr_in_bytes, pack_sockaddr_un_bytes, perl_str_to_raw_bytes, raw_bytes_to_perl_str,
    resolve_io_id_ext, set_os_errno, unpack_sockaddr_in_bytes, unpack_sockaddr_un_bytes,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::bytecode::{CompiledSub, ConstDedup, EvalLocalDesc, LeafMethod, LoopEntry, UpvalDesc};
use crate::bytecode::{warn_flags, Context, Op};
#[cfg(not(target_arch = "wasm32"))]
use crate::gc::{Heap, HeapSnapshot};
use crate::gc::{GcId, GlobObj, HeapObj, IoInner, IoObj, PerlHash};
#[cfg(not(target_arch = "wasm32"))]
use crate::intern::Interner;
use crate::intern::SymId;
use crate::regex_engine::{CompiledRegex, RegexBackend, RegexFlags};
use crate::value::Value;
#[cfg(not(target_arch = "wasm32"))]
use crate::vm::ResourceBudget;
use crate::vm::{NativeFn, SubEntry, Vm, VmResult};
#[cfg(not(target_arch = "wasm32"))]
use perlrs_sys::sysops::SysOps;

static GENSYM_SEQ: PortableAtomicU64 = PortableAtomicU64::new(0);

#[inline(always)]
pub fn ensure_hooks() {
    perlrs_vm::vm::register_vm_hot_hooks(
        perlrs_vm_hot::vm_hot::run_loop_inner_hot,
        perlrs_vm_hot::vm_hot::exec_match_scalar_borrowed_hot,
        perlrs_vm_hot::vm_hot::push_frame_from_list_buf_entry,
        perlrs_vm_hot::vm_hot::pop_frame_entry,
    );
    perlrs_vm::stdlib::register_hooks(perlrs_vm::stdlib::StdlibHooks {
        mark_utf8_str_val,
        is_utf8_flagged,
        require_module,
        load_module,
        native_wants_lvalue,
        native_skips_taint_propagation,
        native_reads_implicit_underscore,
        ensure_perlio_layer_nowarnings,
        ensure_core_version_loaded,
        find_file_in_inc,
        format_cant_locate_error,
        titlecase_char_string,
        universal_version,
        expand_user_props,
        filter_util_push_stream,
        filter_util_set_stream_source,
        filter_util_pop_stream,
        filter_util_has_active_filters,
        filter_util_drain_filtered,
        shared_sync_readonly,
        shared_is_readonly,
        shared_is_hash_locked,
        shared_hash_contains_key,
        shared_sync_hash_readonly_key,
        shared_is_hash_key_readonly,
        shared_check_hash_read_allowed,
        shared_check_hash_write_allowed,
        shared_check_hash_delete_allowed,
        shared_check_hash_clear_allowed,
        shared_array_len,
        shared_sync_array_readonly_elem,
        shared_is_array_elem_readonly,
        bytes_length,
        bytes_substr,
        bytes_index,
        bytes_rindex,
        bytes_chr,
        bytes_ord,
    });
}

struct ThreadSnapshot {
    dir_positions: Vec<(GcId, u32, usize)>,
    scalars: Vec<(GcId, u32, Value)>,
    empty_glob_scalars: Vec<(GcId, u32)>,
    arrays: Vec<(GcId, u32, Vec<Value>)>,
    hashes: Vec<(GcId, u32, Vec<(String, Value)>)>,
}

const EXT_KEY_CHARNAMES_CACHE: &str = "stdlib.charnames_cache";
const EXT_KEY_UNI_NORM_CACHE: &str = "stdlib.uni_norm_cache";
const EXT_KEY_THREAD_SNAPS: &str = "stdlib.thread_snaps";
const EXT_KEY_THREAD_LOCK_STACK: &str = "stdlib.thread_lock_stack";
const EXT_KEY_THREAD_TID_STACK: &str = "stdlib.thread_tid_stack";
#[cfg(target_arch = "wasm32")]
const EXT_KEY_WASM_THREAD_HIDS: &str = "stdlib.wasm_thread_hids";
#[cfg(target_arch = "wasm32")]
const EXT_KEY_WASM_PENDING: &str = "stdlib.wasm_pending";
#[cfg(target_arch = "wasm32")]
const EXT_KEY_WASM_IN_RESUMED: &str = "stdlib.wasm_in_resumed";
#[cfg(target_arch = "wasm32")]
const EXT_KEY_WASM_DRAINING: &str = "stdlib.wasm_draining";
const EXT_KEY_THREADS_INTERNAL_GLOBS: &str = "stdlib.threads_internal_globs";
const EXT_KEY_FILTER_UTIL_STREAMS: &str = "stdlib.filter_util_streams";
const EXT_KEY_THREAD_RUNTIME: &str = "stdlib.thread_runtime";

pub fn mark_utf8_str_val(vm: &Vm, v: Value) {
    if let Some(id) = v.as_heap() {
        if matches!(vm.heap.get(id), Some(HeapObj::Str(_))) {
            let gen = vm.heap.slot_gen(id);
            let mut ce = vm.cold_extra.borrow_mut();
            if ce.glob_ref_taken.len() > 512 {
                ce.glob_ref_taken
                    .retain(|&(gid, g)| vm.heap.is_alive_gen(gid, g));
            }
            ce.glob_ref_taken.insert((id, gen));
        }
    }
}

#[inline(never)]
pub fn is_utf8_flagged(vm: &Vm, v: Value) -> bool {
    let Some(id) = v.as_heap() else {
        return v
            .as_small_str()
            .is_some_and(|(b, l)| b[..l].iter().any(|&byte| byte >= 0xC4));
    };
    let Some(first_slot) = vm.heap.slot(id) else {
        return false;
    };
    let (inner_id, slot) = if let HeapObj::ScalarCell(x) = first_slot.obj {
        let Some(iid) = x.as_heap() else {
            return x
                .as_small_str()
                .is_some_and(|(b, l)| b[..l].iter().any(|&byte| byte >= 0xC4));
        };
        let Some(islot) = vm.heap.slot(iid) else {
            return false;
        };
        (iid, islot)
    } else {
        (id, first_slot)
    };
    let HeapObj::Str(ref s) = slot.obj else {
        return false;
    };
    if slot.header.is_utf8() {
        return true;
    }
    let ast = slot.header.ascii_state();
    if ast == 2 {
        return true;
    }
    let gen = slot.header.gen;
    if (!vm.utf8_flagged.is_empty() && vm.utf8_flagged.contains(&(inner_id.0, gen)))
        || vm.cold_extra.borrow().glob_ref_taken.contains(&(inner_id, gen))
    {
        return true;
    }
    match ast {
        1 | 3 | 4 => false,
        _ => {
            if s.is_ascii() {
                false
            } else {
                s.as_bytes().iter().any(|&b| b >= 0xC4)
            }
        }
    }
}

/// Install a lazy `IO::File::AUTOLOAD` bootstrapper so calling methods on
/// blessed `IO::File` handles (e.g. `*STDOUT{IO}->autoflush`) auto-loads
/// `IO::File` / `IO::Handle` on first use without polluting `%INC` or setting
/// `heap.has_any_destroy`.
#[cold]
#[inline(never)]
pub fn install_io_file_autoload(vm: &mut Vm) {
    let io_pkg = vm.interner.intern("IO::File");
    if vm.find_sub_in_pkg(io_pkg, SymId::AUTOLOAD).is_some() {
        return;
    }
    let had_destroy = vm.heap.has_any_destroy;
    vm.register_native_sub(io_pkg, SymId::AUTOLOAD, io_file_autoload);
    vm.heap.has_any_destroy = had_destroy;
}

#[cold]
#[inline(never)]
fn clear_bootstrap_io_file_autoload(vm: &mut Vm) {
    let io_pkg = vm.interner.intern("IO::File");
    let Some(&gid) = vm.stashes.get(&(io_pkg, SymId::AUTOLOAD)) else {
        return;
    };
    let is_bootstrap = match vm.heap.get(gid) {
        Some(HeapObj::Glob(g)) => g.code.and_then(|v| v.as_heap()).is_some_and(|cid| {
            if let Some(HeapObj::Closure { func_id, .. }) = vm.heap.get(cid) {
                if (*func_id & 0x8000_0000) != 0 {
                    let idx = (*func_id & 0x7FFF_FFFF) as usize;
                    matches!(
                        vm.native_entries.get(idx),
                        Some(SubEntry::Native(f)) if (*f as *const () as usize) == (io_file_autoload as *const () as usize)
                    )
                } else {
                    false
                }
            } else {
                false
            }
        }),
        _ => false,
    };
    if is_bootstrap {
        let old = if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(gid) {
            g.code.take()
        } else {
            None
        };
        if let Some(o) = old {
            vm.heap.release(o);
        }
        vm.bump_pkg_gen(io_pkg);
    }
}

#[cold]
#[inline(never)]
fn io_file_autoload(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let io_pkg = vm.interner.intern("IO::File");
    let (full, _) = vm.read_global_scalar_str(io_pkg, SymId::AUTOLOAD)?;
    let (target_pkg_str, method_name) = full
        .rsplit_once("::")
        .unwrap_or(("IO::File", full.as_str()));
    if matches!(method_name, "DESTROY" | "import" | "unimport") {
        return Ok(Value::UNDEF);
    }
    clear_bootstrap_io_file_autoload(vm);
    let _ = vm.require_module_via_global("IO::File");
    let target_pkg = vm.interner.intern(target_pkg_str);
    let method_sym = vm.interner.intern(method_name);
    let mro = vm.linear_isa(target_pkg);
    let callee_opt = mro
        .iter()
        .find_map(|&cls| vm.find_sub_in_pkg(cls, method_sym));
    if let Some(callee) = callee_opt {
        for &a in &args {
            vm.heap.retain(a);
        }
        vm.heap.retain(callee);
        let res = vm.call_value(callee, args, ctx);
        vm.heap.release(callee);
        return res;
    }
    Err(format!(
        "Can't locate object method \"{}\" via package \"{}\" at {} line {}.\n",
        method_name,
        target_pkg_str,
        vm.current_file(),
        vm.current_line()
    ))
}

/// Load a module via `use` / `no` / `require`.
#[cold]
#[inline(never)]
pub fn require_module(vm: &mut Vm, mod_name: &str) -> VmResult<()> {
    load_module_inner(vm, mod_name, false, None, SymId::MAIN, false)
}

#[cold]
#[inline(never)]
pub fn load_module(
    vm: &mut Vm,
    mod_name: &str,
    negated: bool,
    args: Option<Vec<Value>>,
    caller_pkg: SymId,
) -> VmResult<()> {
    load_module_inner(vm, mod_name, negated, args, caller_pkg, true)
}

#[cold]
#[inline(never)]
fn load_module_inner(
    vm: &mut Vm,
    mod_name: &str,
    negated: bool,
    args: Option<Vec<Value>>,
    caller_pkg: SymId,
    do_import: bool,
) -> VmResult<()> {
    let mod_sym = vm.interner.intern(mod_name);
    if vm.bootstrapping_core_utf8 && mod_name == "utf8" {
        register_utf8_core_subs(vm, mod_sym);
        return Ok(());
    }
    if vm.bootstrapping_core_re && mod_name == "re" {
        let pat_sym = vm.interner.intern("regexp_pattern");
        if vm.find_sub_in_pkg(mod_sym, pat_sym).is_none() {
            register_re_core_subs(vm, mod_sym);
        }
        return Ok(());
    }
    if do_import {
        if vm.cg_require_done_mod.take() == Some(mod_sym) {
            return dispatch_module_import_only(vm, mod_name, negated, args, caller_pkg);
        }
        let cg_pkg = vm.interner.intern("CORE::GLOBAL");
        let req_sym = vm.interner.intern("require");
        if let Some(override_fn) = vm.find_sub_in_pkg(cg_pkg, req_sym) {
            let pm_path = format!("{}.pm", mod_name.replace("::", "/"));
            let arg_v = vm.heap.alloc_str(pm_path);
            let saved_list = std::mem::take(&mut vm.list_buf);
            let saved_lw = vm.list_written;
            vm.heap.retain(override_fn);
            let res = vm.call_value(override_fn, vec![arg_v], Context::Scalar);
            vm.heap.release(override_fn);
            for v in vm.list_buf.drain(..) {
                vm.heap.release(v);
            }
            vm.list_buf = saved_list;
            vm.list_written = saved_lw;
            let rv = match res {
                Ok(v) => v,
                Err(e) => {
                    if let Some(extra) = args {
                        for v in extra {
                            vm.heap.release(v);
                        }
                    }
                    return Err(e);
                }
            };
            vm.heap.release(rv);
            return dispatch_module_import_only(vm, mod_name, negated, args, caller_pkg);
        }
    }
    let inc_key = format!("{}.pm", mod_name.replace("::", "/"));
    let already_loaded = match vm.check_inc_not_failed(&inc_key) {
        Ok(v) => v,
        Err(e) => {
            if let Some(extra) = args {
                for v in extra {
                    vm.heap.release(v);
                }
            }
            return Err(e);
        }
    };
    let inc_is_default = vm.taint_mode == 0
        && vm
            .get_global_array_opt(SymId::MAIN, SymId::INC)
            .map(|id| {
                if vm.tied_arrays.contains_live(id, &vm.heap) {
                    return false;
                }
                let is_str = |elem: Value, expected: &str| -> bool {
                    if let Some((b, l)) = elem.as_small_str() {
                        &b[..l] == expected.as_bytes()
                    } else if let Some(eid) = elem.as_heap() {
                        matches!(vm.heap.get(eid), Some(HeapObj::Str(s)) if s == expected)
                    } else {
                        false
                    }
                };
                match vm.heap.get(id) {
                    Some(HeapObj::Array(a)) if a.len() == 1 => is_str(a[0], "<perlrs-core>"),
                    Some(HeapObj::Array(a)) if a.len() == 2 => {
                        is_str(a[0], "<perlrs-core>") && is_str(a[1], ".")
                    }
                    _ => false,
                }
            })
            .unwrap_or(false);
    if negated
        && inc_is_default
        && matches!(mod_name, "strict" | "warnings" | "utf8" | "integer" | "feature")
    {
        if !already_loaded {
            if let Err(e) = ensure_core_pragma_registered(vm, mod_name) {
                if let Some(extra) = args {
                    for v in extra {
                        vm.heap.release(v);
                    }
                }
                return Err(e);
            }
        }
        if do_import {
            let mod_pkg = vm.interner.intern(mod_name);
            let unimp_sym = vm.interner.intern("unimport");
            if let Some((cv, _owner)) = resolve_module_hook_method(vm, mod_pkg, unimp_sym) {
                if is_default_core_pragma_fn(vm, mod_name, true, cv) {
                    let raw_args = args.as_deref().unwrap_or(&[]);
                    let r = apply_core_pragma_op(vm, mod_name, true, raw_args);
                    if let Some(extra) = args {
                        for v in extra {
                            vm.heap.release(v);
                        }
                    }
                    r?;
                } else {
                    call_module_hook_method(vm, mod_name, cv, args)?;
                }
            } else if let Some(extra) = args {
                for v in extra {
                    vm.heap.release(v);
                }
            }
        } else if let Some(extra) = args {
            for v in extra {
                vm.heap.release(v);
            }
        }
        return Ok(());
    }
    if !negated && inc_is_default && mod_name == "overload" {
        if !already_loaded {
            if let Err(e) = check_module_stashes_writable(vm, "overload") {
                if let Some(extra) = args {
                    for v in extra {
                        vm.heap.release(v);
                    }
                }
                return Err(e);
            }
            let val = vm.heap.alloc_str("<pragma:overload>".to_owned());
            let set_res = vm.set_inc_checked("overload.pm", val);
            vm.heap.release(val);
            if let Err(e) = set_res {
                if let Some(extra) = args {
                    for v in extra {
                        vm.heap.release(v);
                    }
                }
                return Err(e);
            }
            let pkg = vm.interner.intern("overload");
            vm.module_reg_err = None;
            register_native_if_absent(vm, pkg, "import", overload_import, false);
            register_native_if_absent(vm, pkg, "unimport", overload_unimport, false);
            register_native_if_absent(vm, pkg, "constant", overload_constant, false);
            register_native_if_absent(vm, pkg, "remove_constant", overload_remove_constant, false);
            register_native_if_absent(vm, pkg, "Overloaded", overload_overloaded, false);
            register_native_if_absent(vm, pkg, "StrVal", overload_strval, false);
            register_native_if_absent(vm, pkg, "AddrRef", overload_addrref, false);
            register_native_if_absent(vm, pkg, "Method", overload_method, false);
            register_native_if_absent(vm, pkg, "_resolve_qr", overload_resolve_qr, false);
            if let Some(e) = vm.module_reg_err.take() {
                let _ = vm.remove_inc_checked("overload.pm");
                if let Some(extra) = args {
                    for v in extra {
                        vm.heap.release(v);
                    }
                }
                return Err(e);
            }
        }
        if do_import {
            let pkg = vm.interner.intern("overload");
            if let Some((cv, _owner)) = resolve_module_hook_method(vm, pkg, SymId::IMPORT) {
                if is_native_sub_fn(vm, cv, overload_import) {
                    if let Some(import_args) = args {
                        let mut i = 0;
                        let mut ov_res = Ok(());
                        while i + 1 < import_args.len() {
                            let op = import_args[i]
                                .to_perl_string(&vm.heap, &vm.interner)
                                .into_owned();
                            let handler = import_args[i + 1];
                            if let Err(e) = vm.set_overload_checked(caller_pkg, op, handler) {
                                ov_res = Err(e);
                                break;
                            }
                            i += 2;
                        }
                        for v in import_args {
                            vm.heap.release(v);
                        }
                        ov_res?;
                    }
                } else {
                    call_module_hook_method(vm, mod_name, cv, args)?;
                }
            } else if let Some(extra) = args {
                for v in extra {
                    vm.heap.release(v);
                }
            }
        } else if let Some(extra) = args {
            for v in extra {
                vm.heap.release(v);
            }
        }
        return Ok(());
    }
    if !negated
        && inc_is_default
        && matches!(mod_name, "strict" | "warnings" | "utf8" | "integer" | "feature")
    {
        if !already_loaded {
            if let Err(e) = ensure_core_pragma_registered(vm, mod_name) {
                if let Some(extra) = args {
                    for v in extra {
                        vm.heap.release(v);
                    }
                }
                return Err(e);
            }
        }
        if do_import {
            let mod_pkg = vm.interner.intern(mod_name);
            if let Some((cv, _owner)) = resolve_module_hook_method(vm, mod_pkg, SymId::IMPORT) {
                if is_default_core_pragma_fn(vm, mod_name, false, cv) {
                    let raw_args = args.as_deref().unwrap_or(&[]);
                    let r = apply_core_pragma_op(vm, mod_name, false, raw_args);
                    if let Some(extra) = args {
                        for v in extra {
                            vm.heap.release(v);
                        }
                    }
                    r?;
                } else {
                    call_module_hook_method(vm, mod_name, cv, args)?;
                }
            } else if let Some(extra) = args {
                for v in extra {
                    vm.heap.release(v);
                }
            }
        } else if let Some(extra) = args {
            for v in extra {
                vm.heap.release(v);
            }
        }
        return Ok(());
    }
    load_module_slow(vm, mod_name, negated, args, caller_pkg, do_import, already_loaded)
}

#[cold]
#[inline(never)]
fn register_re_core_subs(vm: &mut Vm, pkg: SymId) {
    register_native(vm, pkg, "is_regexp", re_is_regexp, false);
    register_native(vm, pkg, "regexp_pattern", re_regexp_pattern, false);
}

#[cold]
#[inline(never)]
fn register_utf8_core_subs(vm: &mut Vm, pkg: SymId) {
    let subs: [(&str, NativeFn); 8] = [
        ("native_to_unicode", utf8_identity),
        ("unicode_to_native", utf8_identity),
        ("is_utf8", utf8_true),
        ("upgrade", utf8_upgrade),
        ("downgrade", utf8_downgrade),
        ("encode", utf8_encode),
        ("decode", utf8_decode),
        ("valid", utf8_valid),
    ];
    for (name, f) in subs {
        let sym = vm.interner.intern(name);
        if vm.find_sub_in_pkg(pkg, sym).is_none() {
            vm.register_native_sub(pkg, sym, f);
        }
    }
}

#[inline(never)]
fn load_module_slow(
    vm: &mut Vm,
    mod_name: &str,
    negated: bool,
    args: Option<Vec<Value>>,
    caller_pkg: SymId,
    do_import: bool,
    already_loaded: bool,
) -> VmResult<()> {
    let inc_key = format!("{}.pm", mod_name.replace("::", "/"));

    if !already_loaded {
        if mod_name == "version" {
            let vpkg = vm.interner.intern("version");
            let new_sym = vm.interner.intern("new");
            if vm.find_sub_in_pkg(vpkg, new_sym).is_none() {
                ensure_core_version_loaded(vm);
            }
        } else if mod_name == "bytes" {
            let bpkg = SymId::BYTES;
            register_native_if_absent(vm, bpkg, "length", bytes_length, false);
            register_native_if_absent(vm, bpkg, "substr", bytes_substr, false);
            register_native_if_absent(vm, bpkg, "chr", bytes_chr, false);
            register_native_if_absent(vm, bpkg, "ord", bytes_ord, false);
            register_native_if_absent(vm, bpkg, "index", bytes_index, false);
            register_native_if_absent(vm, bpkg, "rindex", bytes_rindex, false);
        } else if mod_name == "overload" {
            let opkg = vm.interner.intern("overload");
            register_native_if_absent(vm, opkg, "_resolve_qr", overload_resolve_qr, false);
        }
        // Walk `@INC` in exact array order per Perl 5 `require` semantics:
        // - Supports tied `@INC` (FETCHSIZE/FETCH) and tied scalar elements inside `@INC`.
        // - Supports CODEREF, unblessed ARRAYREF (`[$code, @args]`), and blessed object (`->INC`).
        // - Non-searchable paths (`/`, `./`, `../`) skip dir searches and still consult `@INC` hooks.
        // - Sets `$INC{$inc_key} = $hook` unless the hook already populated `$INC{$inc_key}`.
        let is_non_searchable = inc_key.starts_with('/')
            || inc_key.starts_with("./")
            || inc_key.starts_with("../");
        let Some(inc_id) = vm.get_global_array_opt(SymId::MAIN, SymId::INC) else {
            return Err(format_cant_locate_error_mut(vm, &inc_key));
        };
        let (mut tied_state, mut plain_raw): (Option<(Value, usize)>, Vec<Value>) =
            if let Some(tie_obj) = vm.tied_arrays.get_live(inc_id, &vm.heap) {
                vm.heap.retain(tie_obj);
                let sz = match call_tied_inc_method(vm, tie_obj, "FETCHSIZE", &[]) {
                    Ok(Some(v)) => {
                        let raw_sz = v.to_i64(&vm.heap);
                        vm.heap.release(v);
                        if raw_sz < 0 || raw_sz > i32::MAX as i64 {
                            vm.heap.release(tie_obj);
                            return Err(vm.err_at("FETCHSIZE returned a negative value"));
                        }
                        raw_sz as usize
                    }
                    Ok(None) => 0,
                    Err(e) => {
                        vm.heap.release(tie_obj);
                        return Err(e);
                    }
                };
                (Some((tie_obj, sz)), Vec::new())
            } else {
                let raw: Vec<Value> = match vm.heap.get(inc_id) {
                    Some(HeapObj::Array(arr)) => arr.clone(),
                    _ => Vec::new(),
                };
                for &v in &raw {
                    vm.heap.retain(v);
                }
                (None, raw)
            };
        let total = match tied_state {
            Some((_, sz)) => sz,
            None => plain_raw.len(),
        };
        let cleanup_inc = |vm: &mut Vm, tied: &mut Option<(Value, usize)>, raw: &mut Vec<Value>| {
            if let Some((to, _)) = tied.take() {
                vm.heap.release(to);
            }
            for v in raw.drain(..) {
                vm.heap.release(v);
            }
        };
        let mut loaded = false;
        for i in 0..total {
            let entry = if let Some((tie_obj, _)) = tied_state {
                let idx_v = Value::from_i48_unchecked(i as i64);
                match call_tied_inc_method(vm, tie_obj, "FETCH", &[idx_v]) {
                    Ok(Some(val)) => val,
                    Ok(None) => Value::UNDEF,
                    Err(e) => {
                        cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                        return Err(e);
                    }
                }
            } else {
                let v = plain_raw[i];
                if let Some(cid) = v.as_heap() {
                    if matches!(vm.heap.get(cid), Some(HeapObj::ScalarCell(_))) {
                        match vm.read_cell_maybe_tied(cid) {
                            Ok(rv) => rv,
                            Err(e) => {
                                cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                                return Err(e);
                            }
                        }
                    } else {
                        vm.heap.retain(v);
                        v
                    }
                } else {
                    v
                }
            };
            let hook_call_opt = match resolve_inc_hook(vm, entry, &inc_key, do_import) {
                Ok(h) => h,
                Err(e) => {
                    vm.heap.release(entry);
                    cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                    return Err(e);
                }
            };
            if let Some(hook_call) = hook_call_opt {
                let fname_v = vm.heap.alloc_str(inc_key.clone());
                let prev_hook = vm.in_inc_hook;
                vm.in_inc_hook = true;
                let saved_list = std::mem::take(&mut vm.list_buf);
                let saved_lw = vm.list_written;
                vm.heap.retain(hook_call.callee);
                vm.heap.retain(entry);
                let res = vm.call_value(hook_call.callee, vec![entry, fname_v], Context::List);
                let mut ret_items = std::mem::take(&mut vm.list_buf);
                let lw = vm.list_written;
                vm.list_buf = saved_list;
                vm.list_written = saved_lw;
                vm.in_inc_hook = prev_hook;
                let rv = match res {
                    Ok(v) => v,
                    Err(e) => {
                        for it in ret_items {
                            vm.heap.release(it);
                        }
                        vm.heap.release(entry);
                        cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                        return Err(e);
                    }
                };
                if !lw && ret_items.is_empty() && rv.is_defined(&vm.heap) {
                    ret_items.push(rv);
                } else {
                    vm.heap.release(rv);
                }
                let has_valid_hook_return = inc_hook_return_is_valid(vm, &ret_items);
                if has_valid_hook_return {
                    let src_res = read_inc_hook_source(vm, &ret_items, &inc_key);
                    for it in ret_items {
                        vm.heap.release(it);
                    }
                    let src = match src_res {
                        Ok(s) => s,
                        Err(e) => {
                            vm.heap.release(entry);
                            cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                            return Err(e);
                        }
                    };
                    let has_inc_already = match vm.has_inc_checked(&inc_key) {
                        Ok(b) => b,
                        Err(e) => {
                            vm.heap.release(entry);
                            cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                            return Err(e);
                        }
                    };
                    if !has_inc_already {
                        let set_res = vm.set_inc_checked(&inc_key, entry);
                        vm.heap.release(entry);
                        if let Err(e) = set_res {
                            cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                            return Err(e);
                        }
                    } else {
                        vm.heap.release(entry);
                    }
                    let saved_hints = vm.save_and_clear_live_hints();
                    let run_res = vm.run_require_source_in_file(&src, &inc_key, SymId::MAIN, &inc_key);
                    vm.restore_and_release_live_hints(saved_hints);
                    cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                    let mod_ret = run_res?;
                    let truthy = mod_ret.is_truthy(&vm.heap);
                    vm.heap.release(mod_ret);
                    if !truthy {
                        let _ = vm.remove_inc_checked(&inc_key);
                        return Err(vm.err_at_cur_parts("", &inc_key, " did not return a true value"));
                    }
                    loaded = true;
                    break;
                }
                for it in ret_items {
                    vm.heap.release(it);
                }
                vm.heap.release(entry);
                continue;
            }
            if !is_non_searchable && entry.is_defined(&vm.heap) && vm.taint_mode != 0 {
                if let Err(e) = vm.require_untainted(entry, "dependency in require") {
                    vm.heap.release(entry);
                    cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                    return Err(e);
                }
            }
            if is_non_searchable || !entry.is_defined(&vm.heap) {
                vm.heap.release(entry);
                continue;
            }
            let dir = entry.to_perl_string(&vm.heap, &vm.interner).into_owned();
            vm.heap.release(entry);
            if dir == "<perlrs-core>" {
                match try_load_builtin_or_native_module(vm, mod_name, &inc_key) {
                    Ok(true) => {
                        cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                        loaded = true;
                        break;
                    }
                    Ok(false) => continue,
                    Err(e) => {
                        cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                        return Err(e);
                    }
                }
            }
            if !dir.is_empty() {
                let d = dir.trim_end_matches('/');
                let pm_path = if d.is_empty() {
                    format!("/{}", inc_key)
                } else {
                    format!("{}/{}", d, inc_key)
                };
                let pmc_path = if inc_key.ends_with(".pm") {
                    Some(format!("{}c", pm_path))
                } else {
                    None
                };
                let chosen = pmc_path
                    .filter(|p| vm.sysops.is_file(Path::new(p)))
                    .or_else(|| vm.sysops.is_file(Path::new(&pm_path)).then_some(pm_path));
                if let Some(path) = chosen {
                    let (code, mod_raw_l1) = match vm.sysops.read_file(Path::new(&path)) {
                        Ok(b) => vm.decode_require_source_bytes_ex(&b),
                        Err(e) => {
                            cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                            let display_path = path.strip_prefix("./").unwrap_or(&path);
                            let raw_msg = e.to_string();
                            let clean_msg = raw_msg.split(" (os error").next().unwrap_or(&raw_msg);
                            return Err(vm.err_at_cur_parts(
                                "Can't locate ",
                                display_path,
                                &format!(": {}", clean_msg),
                            ));
                        }
                    };
                    let pv = vm.heap.alloc_str(path.clone());
                    let set_res = vm.set_inc_checked(&inc_key, pv);
                    vm.heap.release(pv);
                    if let Err(e) = set_res {
                        cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                        return Err(e);
                    }
                    // Perl 5 clears compile-time `$^H` / `%^H` across `require` file boundaries
                    let saved_hints = vm.save_and_clear_live_hints();
                    let saved_raw_l1 = vm.source_is_raw_latin1;
                    vm.source_is_raw_latin1 = mod_raw_l1;
                    let run_res = vm.run_require_source_in_file(&code, &path, SymId::MAIN, &inc_key);
                    vm.source_is_raw_latin1 = saved_raw_l1;
                    vm.restore_and_release_live_hints(saved_hints);
                    cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                    let rv = run_res?;
                    let truthy = rv.is_truthy(&vm.heap);
                    vm.heap.release(rv);
                    if !truthy {
                        let _ = vm.remove_inc_checked(&inc_key);
                        return Err(vm.err_at_cur_parts("", &inc_key, " did not return a true value"));
                    }
                    loaded = true;
                    break;
                }
            }
        }
        if !loaded {
            if matches!(
                mod_name,
                "PerlIO::encoding" | "PerlIO::via" | "PerlIO::mmap" | "PerlIO::scalar"
            ) && vm.has_inc("PerlIO.pm")
            {
                match try_load_builtin_or_native_module(vm, mod_name, &inc_key) {
                    Ok(true) => {
                        cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                        loaded = true;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        cleanup_inc(vm, &mut tied_state, &mut plain_raw);
                        return Err(e);
                    }
                }
            }
        }
        if !loaded {
            cleanup_inc(vm, &mut tied_state, &mut plain_raw);
            return Err(format_cant_locate_error_mut(vm, &inc_key));
        }
        if mod_name == "Scalar::Util" {
            let pkg = vm.interner.intern("Scalar::Util");
            register_native_if_absent(vm, pkg, "blessed", su_blessed, false);
            register_native_if_absent(vm, pkg, "reftype", su_reftype, false);
            register_native_if_absent(vm, pkg, "refaddr", su_refaddr, false);
            register_native_if_absent(vm, pkg, "weaken", su_weaken, false);
            register_native_if_absent(vm, pkg, "isweak", su_isweak, false);
            register_native_if_absent(vm, pkg, "unweaken", su_unweaken, false);
            register_native_if_absent(vm, pkg, "looks_like_number", su_looks_like_number, false);
            register_native_if_absent(vm, pkg, "dualvar", su_dualvar, false);
            register_native_if_absent(vm, pkg, "tainted", su_tainted, false);
            register_native_if_absent(vm, pkg, "isdual", su_isdual, false);
            register_native_if_absent(vm, pkg, "openhandle", su_openhandle, false);
            register_native_if_absent(vm, pkg, "readonly", su_readonly, false);
            register_native_if_absent(vm, pkg, "isvstring", su_isvstring, false);
        }
    }

    if !do_import {
        if let Some(extra) = args {
            for v in extra {
                vm.heap.release(v);
            }
        }
        return Ok(());
    }

    dispatch_module_import_only(vm, mod_name, negated, args, caller_pkg)
}

#[cold]
#[inline(never)]
fn try_load_builtin_or_native_module(vm: &mut Vm, mod_name: &str, inc_key: &str) -> VmResult<bool> {
    if try_load_native_module(vm, mod_name, inc_key)? {
        return Ok(true);
    }
    if register_builtin_pragma_module(vm, mod_name, inc_key)? {
        return Ok(true);
    }
    if mod_name == "AnyDBM_File" || mod_name == "SDBM_File" {
        check_module_stashes_writable(vm, mod_name)?;
        let val = vm.heap.alloc_str(format!("<native:{}>", mod_name));
        let set_res = vm.set_inc_checked(inc_key, val);
        vm.heap.release(val);
        set_res?;
        let src = format!("package {}; our @ISA = ('PerlRS::DBM'); 1;", mod_name);
        let fname = format!("<{}.pm>", mod_name);
        match vm.run_source_in_file(&src, &fname, SymId::MAIN) {
            Ok(v) => vm.heap.release(v),
            Err(e) => {
                let _ = vm.remove_inc_checked(inc_key);
                return Err(e);
            }
        }
        return Ok(true);
    }
    Ok(false)
}

#[inline(never)]
fn dispatch_module_import_only(
    vm: &mut Vm,
    mod_name: &str,
    negated: bool,
    args: Option<Vec<Value>>,
    _caller_pkg: SymId,
) -> VmResult<()> {
    let mod_sym = vm.interner.intern(mod_name);
    let method_sym = if negated {
        vm.interner.intern("unimport")
    } else {
        SymId::IMPORT
    };
    if let Some((cv, _owner)) = resolve_module_hook_method(vm, mod_sym, method_sym) {
        call_module_hook_method(vm, mod_name, cv, args)?;
        if mod_name == "open" && !negated {
            let open_sym = vm.interner.intern("^OPEN");
            let open_val = vm.get_global_scalar(SymId::MAIN, open_sym);
            if open_val.is_defined(&vm.heap) {
                let s = open_val.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if let Some((in_l, out_l)) = s.split_once('\0') {
                    pragma_update_hints_bits(vm, 0x0002_0000, 0)?;
                    vm.set_live_hint_str_checked(
                        "open<",
                        if in_l.is_empty() { None } else { Some(in_l) },
                    )?;
                    vm.set_live_hint_str_checked(
                        "open>",
                        if out_l.is_empty() { None } else { Some(out_l) },
                    )?;
                }
            }
        }
    } else if let Some(extra) = args {
        for v in extra {
            vm.heap.release(v);
        }
    }
    Ok(())
}

pub(crate) fn find_file_in_inc(vm: &Vm, rel: &str) -> Option<String> {
    find_in_inc(vm, rel)
}

#[cold]
#[inline(never)]
fn find_in_inc(vm: &Vm, rel: &str) -> Option<String> {
    let inc_id = vm.get_global_array_opt(SymId::MAIN, SymId::INC)?;
    let dirs: Vec<String> = match vm.heap.get(inc_id) {
        Some(HeapObj::Array(arr)) => arr
            .iter()
            .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
            .collect(),
        _ => Vec::new(),
    };
    let pmc_rel = if rel.ends_with(".pm") {
        Some(format!("{}c", rel))
    } else {
        None
    };
    for d in dirs {
        let base = if d.len() > 1 { d.trim_end_matches('/') } else { d.as_str() };
        if let Some(ref pmc) = pmc_rel {
            let cand_pmc = Path::new(base).join(pmc);
            if vm.sysops.is_file(&cand_pmc) {
                return Some(cand_pmc.to_string_lossy().into_owned());
            }
        }
        let candidate = Path::new(base).join(rel);
        if vm.sysops.is_file(&candidate) {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

#[cold]
#[inline(never)]
fn export_symbols(vm: &mut Vm, from_pkg: SymId, to_pkg: SymId, requested: &[Value]) -> VmResult<()> {
    let max_depth = vm.budget.max_depth;
    let mut seen: HashSet<String> = HashSet::new();
    export_symbols_inner(vm, from_pkg, to_pkg, requested, 0, max_depth, &mut seen)
}

#[cold]
#[inline(never)]
fn read_export_list_array(vm: &mut Vm, pkg: SymId, arr_sym: SymId) -> VmResult<Vec<String>> {
    let Some(arr_id) = vm.get_global_array_opt(pkg, arr_sym) else {
        return Ok(Vec::new());
    };
    if let Some(tie_obj) = vm.tied_arrays.get_live(arr_id, &vm.heap) {
        vm.heap.retain(tie_obj);
        let sz = match call_tied_inc_method(vm, tie_obj, "FETCHSIZE", &[]) {
            Ok(Some(v)) => {
                let raw_sz = v.to_i64(&vm.heap);
                vm.heap.release(v);
                if raw_sz < 0 || raw_sz > i32::MAX as i64 {
                    vm.heap.release(tie_obj);
                    let msg = if raw_sz < 0 {
                        "FETCHSIZE returned a negative value"
                    } else {
                        "FETCHSIZE returned an out-of-range value"
                    };
                    return Err(vm.err_at(msg));
                }
                raw_sz as usize
            }
            Ok(None) => 0,
            Err(e) => {
                vm.heap.release(tie_obj);
                return Err(e);
            }
        };
        let mut out = Vec::new();
        for i in 0..sz {
            let idx_v = Value::from_i48_unchecked(i as i64);
            match call_tied_inc_method(vm, tie_obj, "FETCH", &[idx_v]) {
                Ok(Some(v)) => {
                    let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    vm.heap.release(v);
                    out.push(s);
                }
                Ok(None) => out.push(String::new()),
                Err(e) => {
                    vm.heap.release(tie_obj);
                    return Err(e);
                }
            }
        }
        vm.heap.release(tie_obj);
        Ok(out)
    } else {
        match vm.heap.get(arr_id) {
            Some(HeapObj::Array(arr)) => Ok(arr
                .iter()
                .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
                .collect()),
            _ => Ok(Vec::new()),
        }
    }
}

#[cold]
#[inline(never)]
fn export_single_symbol(
    vm: &mut Vm,
    from_pkg: SymId,
    to_pkg: SymId,
    raw_name: &str,
    allowed: Option<&HashSet<String>>,
) -> VmResult<()> {
    if raw_name.is_empty() {
        if let Some(ok_set) = allowed {
            if !ok_set.contains(raw_name) {
                let from_s = vm.interner.resolve(from_pkg).to_owned();
                return Err(vm.err_at(&format!(
                    "\"{}\" is not exported by the {} module",
                    raw_name, from_s
                )));
            }
        }
        return Ok(());
    }
    let first = raw_name.as_bytes()[0];
    if matches!(first, b'$' | b'@' | b'%' | b'*') {
        if let Some(ok_set) = allowed {
            if !ok_set.contains(raw_name) {
                let from_s = vm.interner.resolve(from_pkg).to_owned();
                return Err(vm.err_at(&format!(
                    "\"{}\" is not exported by the {} module",
                    raw_name, from_s
                )));
            }
        }
        let short = &raw_name[1..];
        if short.is_empty() {
            return Ok(());
        }
        vm.check_stash_write_allowed(to_pkg, short)?;
        let sym = vm.interner.intern(short);
        match first {
            b'$' => {
                let src_cid = vm.ensure_global_scalar_cell(from_pkg, sym);
                let dst_gid = vm.get_or_create_glob(to_pkg, sym);
                vm.heap.retain_id(src_cid);
                let old = if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(dst_gid) {
                    g.scalar.replace(src_cid)
                } else {
                    vm.heap.release_id(src_cid);
                    None
                };
                if let Some(o) = old {
                    vm.heap.release_id(o);
                }
                vm.vars_imported.insert((to_pkg, b'$', sym));
            }
            b'@' => {
                let src_aid = vm.get_global_array(from_pkg, sym);
                let dst_gid = vm.get_or_create_glob(to_pkg, sym);
                vm.heap.retain_id(src_aid);
                let old = if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(dst_gid) {
                    g.array.replace(src_aid)
                } else {
                    vm.heap.release_id(src_aid);
                    None
                };
                if let Some(o) = old {
                    vm.heap.release_id(o);
                }
                vm.vars_imported.insert((to_pkg, b'@', sym));
                for e in &mut vm.container_ic4 {
                    e.1 = SymId::EMPTY;
                }
            }
            b'%' => {
                let src_hid = vm.get_global_hash(from_pkg, sym);
                let dst_gid = vm.get_or_create_glob(to_pkg, sym);
                vm.heap.retain_id(src_hid);
                let old = if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(dst_gid) {
                    g.hash.replace(src_hid)
                } else {
                    vm.heap.release_id(src_hid);
                    None
                };
                if let Some(o) = old {
                    vm.heap.release_id(o);
                }
                vm.vars_imported.insert((to_pkg, b'%', sym));
                for e in &mut vm.container_ic4 {
                    e.1 = SymId::EMPTY;
                }
            }
            b'*' => {
                let src_gid = vm.get_or_create_glob(from_pkg, sym);
                vm.heap.retain_id(src_gid);
                let old = vm.stashes.insert((to_pkg, sym), src_gid);
                if let Some(o) = old {
                    vm.heap.release_id(o);
                }
                vm.vars_imported.insert((to_pkg, b'$', sym));
                vm.vars_imported.insert((to_pkg, b'@', sym));
                vm.vars_imported.insert((to_pkg, b'%', sym));
                if vm.find_sub_in_pkg(from_pkg, sym).is_some() {
                    if vm.const_subs.contains(&(from_pkg, sym)) {
                        vm.const_subs.insert((to_pkg, sym));
                    }
                    if let Some(proto) = vm.sub_proto_cache.get(&(from_pkg, sym)).cloned() {
                        vm.set_sub_proto_cache(to_pkg, sym, proto);
                    }
                    if to_pkg != from_pkg {
                        vm.imported_cvs.insert((to_pkg, sym));
                    }
                    vm.record_builtin_override_sub(to_pkg, sym);
                }
                for e in &mut vm.container_ic4 {
                    e.1 = SymId::EMPTY;
                }
            }
            _ => {}
        }
        return Ok(());
    }
    let short = raw_name.strip_prefix('&').unwrap_or(raw_name);
    if let Some(ok_set) = allowed {
        if !ok_set.contains(short) {
            let from_s = vm.interner.resolve(from_pkg).to_owned();
            return Err(vm.err_at(&format!(
                "\"{}\" is not exported by the {} module",
                raw_name, from_s
            )));
        }
    }
    let sym = vm.interner.intern(short);
    if let Some(code) = vm.find_sub_in_pkg(from_pkg, sym) {
        vm.check_stash_write_allowed(to_pkg, short)?;
        vm.set_sub_val(to_pkg, sym, code);
        if vm.const_subs.contains(&(from_pkg, sym)) {
            vm.const_subs.insert((to_pkg, sym));
        }
        if let Some(proto) = vm.sub_proto_cache.get(&(from_pkg, sym)).cloned() {
            vm.set_sub_proto_cache(to_pkg, sym, proto);
        }
        if to_pkg != from_pkg {
            vm.imported_cvs.insert((to_pkg, sym));
        }
        vm.record_builtin_override_sub(to_pkg, sym);
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn export_symbols_inner(
    vm: &mut Vm,
    from_pkg: SymId,
    to_pkg: SymId,
    requested: &[Value],
    depth: usize,
    max_depth: usize,
    seen: &mut HashSet<String>,
) -> VmResult<()> {
    if depth >= max_depth {
        return Ok(());
    }
    let default_exports = read_export_list_array(vm, from_pkg, SymId::EXPORT)?;
    let ok_exports = read_export_list_array(vm, from_pkg, SymId::EXPORT_OK)?;
    let mut allowed: HashSet<String> = HashSet::with_capacity(default_exports.len() + ok_exports.len());
    for item in default_exports.iter().chain(ok_exports.iter()) {
        if item.is_empty() {
            continue;
        }
        if matches!(item.as_bytes()[0], b'$' | b'@' | b'%' | b'*') {
            allowed.insert(item.clone());
        } else {
            allowed.insert(item.strip_prefix('&').unwrap_or(item).to_owned());
        }
    }
    let is_default_import = requested.is_empty();
    if is_default_import {
        for n in default_exports {
            export_single_symbol(vm, from_pkg, to_pkg, &n, None)?;
        }
        return Ok(());
    }
    let names: Vec<String> = requested
        .iter()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .collect();

    let resolve_export_tag = |vm: &mut Vm,
                              tag: &str,
                              explicit_colon: bool,
                              prefetched: Option<Value>|
     -> VmResult<Vec<String>> {
        let tag_ref_val: Option<(Value, bool)> = if let Some(pv) = prefetched {
            Some((pv, true))
        } else if let Some(tags_id) = vm.get_global_hash_opt(from_pkg, SymId::EXPORT_TAGS) {
            if let Some(tie_obj) = vm.tied_hashes.get_live(tags_id, &vm.heap) {
                vm.heap.retain(tie_obj);
                let kv = vm.heap.alloc_str(tag.to_owned());
                let mut tag_exists = true;
                if explicit_colon {
                    if let Some(er) = vm.call_tied_container_method(
                        tie_obj,
                        SymId::EXISTS_METHOD,
                        &[kv],
                        Context::Scalar,
                    ) {
                        match er {
                            Ok(ev) => {
                                tag_exists = ev.is_truthy(&vm.heap);
                                vm.heap.release(ev);
                            }
                            Err(e) => {
                                vm.heap.release(kv);
                                vm.heap.release(tie_obj);
                                return Err(e);
                            }
                        }
                    }
                }
                let fetch_res = if tag_exists {
                    vm.call_tied_container_method(
                        tie_obj,
                        SymId::FETCH,
                        &[kv],
                        Context::Scalar,
                    )
                } else {
                    None
                };
                vm.heap.release(kv);
                vm.heap.release(tie_obj);
                match fetch_res {
                    Some(Ok(v)) if v.is_defined(&vm.heap) => Some((v, true)),
                    Some(Ok(v)) => {
                        vm.heap.release(v);
                        None
                    }
                    Some(Err(e)) => return Err(e),
                    None => None,
                }
            } else {
                match vm.heap.get(tags_id) {
                    Some(HeapObj::Hash(m)) => m
                        .get(tag)
                        .copied()
                        .filter(|v| v.is_defined(&vm.heap))
                        .map(|v| (v, false)),
                    _ => None,
                }
            }
        } else {
            None
        };
        if tag_ref_val.is_none() && explicit_colon {
            let from_s = vm.interner.resolve(from_pkg).to_owned();
            return Err(vm.err_at(&format!(
                "\"{}\" is not defined in %{}::EXPORT_TAGS",
                tag, from_s
            )));
        }
        let Some((v, owned)) = tag_ref_val else {
            return Ok(Vec::new());
        };
        let Some(aid) = v.as_ref_target(&vm.heap) else {
            if owned {
                vm.heap.release(v);
            }
            return Err(vm.err_at("Not an ARRAY reference"));
        };
        let res_vals = if let Some(atie) = vm.tied_arrays.get_live(aid, &vm.heap) {
            vm.heap.retain(atie);
            let sz = match call_tied_inc_method(vm, atie, "FETCHSIZE", &[]) {
                Ok(Some(sv)) => {
                    let raw_sz = sv.to_i64(&vm.heap);
                    vm.heap.release(sv);
                    if raw_sz < 0 || raw_sz > i32::MAX as i64 {
                        vm.heap.release(atie);
                        if owned {
                            vm.heap.release(v);
                        }
                        let msg = if raw_sz < 0 {
                            "FETCHSIZE returned a negative value"
                        } else {
                            "FETCHSIZE returned an out-of-range value"
                        };
                        return Err(vm.err_at(msg));
                    }
                    raw_sz as usize
                }
                Ok(None) => 0,
                Err(e) => {
                    vm.heap.release(atie);
                    if owned {
                        vm.heap.release(v);
                    }
                    return Err(e);
                }
            };
            let mut out = Vec::new();
            for idx in 0..sz {
                let iv = Value::from_i48_unchecked(idx as i64);
                match call_tied_inc_method(vm, atie, "FETCH", &[iv]) {
                    Ok(Some(ev)) => {
                        out.push(ev.to_perl_string(&vm.heap, &vm.interner).into_owned());
                        vm.heap.release(ev);
                    }
                    Ok(None) => out.push(String::new()),
                    Err(e) => {
                        vm.heap.release(atie);
                        if owned {
                            vm.heap.release(v);
                        }
                        return Err(e);
                    }
                }
            }
            vm.heap.release(atie);
            out
        } else if let Some(HeapObj::Array(a)) = vm.heap.get(aid) {
            a.iter()
                .map(|x| x.to_perl_string(&vm.heap, &vm.interner).into_owned())
                .collect()
        } else {
            if owned {
                vm.heap.release(v);
            }
            return Err(vm.err_at("Not an ARRAY reference"));
        };
        if owned {
            vm.heap.release(v);
        }
        Ok(res_vals)
    };
    let match_export_regex = |pat_str: &str, allowed_set: &HashSet<String>| -> VmResult<Vec<String>> {
        if pat_str.is_empty() {
            return Ok(Vec::new());
        }
        let rx = crate::regex_engine::CompiledRegex::compile(
            pat_str,
            crate::regex_engine::RegexFlags::default(),
        )
        .map_err(|e| format!("Invalid Exporter regex /{}/: {}", pat_str, e))?;
        let mut matched: Vec<String> = allowed_set
            .iter()
            .filter(|cand| rx.find_from(cand, 0).is_some())
            .cloned()
            .collect();
        matched.sort();
        Ok(matched)
    };

    let mut effective_names: Vec<String> = Vec::with_capacity(names.len() + 1);
    if depth == 0 && names.first().is_some_and(|s| s.starts_with('!')) {
        effective_names.push(":DEFAULT".to_owned());
    }
    effective_names.extend(names);

    let mut to_export: Vec<String> = Vec::new();

    for n in effective_names {
        if let Some(neg) = n.strip_prefix('!') {
            let neg_syms: Vec<String> = if neg == ":DEFAULT" {
                default_exports.clone()
            } else if let Some(tag) = neg.strip_prefix(':') {
                resolve_export_tag(vm, tag, true, None)?
            } else if neg.starts_with('/') && neg.ends_with('/') && neg.len() >= 2 {
                match_export_regex(&neg[1..neg.len() - 1], &allowed)?
            } else {
                vec![neg.to_owned()]
            };
            let mut rm: HashSet<String> = HashSet::new();
            for ns in neg_syms {
                let norm = ns.strip_prefix('&').unwrap_or(&ns).to_owned();
                rm.insert(norm);
                rm.insert(ns);
            }
            to_export.retain(|sym| {
                let norm = sym.strip_prefix('&').unwrap_or(sym);
                !rm.contains(sym.as_str()) && !rm.contains(norm)
            });
            continue;
        }
        if n == ":DEFAULT" {
            to_export.extend(default_exports.iter().cloned());
            continue;
        }
        if n.starts_with('/') && n.ends_with('/') && n.len() >= 2 {
            let matched = match_export_regex(&n[1..n.len() - 1], &allowed)?;
            to_export.extend(matched);
            continue;
        }
        let mut prefetched_tag_val: Option<Value> = None;
        let explicit_colon_tag = n.strip_prefix(':');
        let is_bare_posix_tag = explicit_colon_tag.is_none()
            && !n.starts_with('&')
            && vm.interner.resolve(from_pkg) == "POSIX"
            && n.ends_with("_h");
        let tag_opt = if let Some(t) = explicit_colon_tag {
            Some(t)
        } else if is_bare_posix_tag {
            if let Some(tags_id) = vm.get_global_hash_opt(from_pkg, SymId::EXPORT_TAGS) {
                if let Some(tie_obj) = vm.tied_hashes.get_live(tags_id, &vm.heap) {
                    vm.heap.retain(tie_obj);
                    let kv = vm.heap.alloc_str(n.clone());
                    let exists_res = vm.call_tied_container_method(
                        tie_obj,
                        SymId::EXISTS_METHOD,
                        &[kv],
                        Context::Scalar,
                    );
                    let found = match exists_res {
                        Some(Ok(v)) => {
                            let t = v.is_truthy(&vm.heap);
                            vm.heap.release(v);
                            t
                        }
                        Some(Err(e)) => {
                            vm.heap.release(kv);
                            vm.heap.release(tie_obj);
                            return Err(e);
                        }
                        None => match vm.tied_hashes.get_live(tags_id, &vm.heap) {
                            Some(to2) => {
                                vm.heap.retain(to2);
                                let fr = vm.call_tied_container_method(
                                    to2,
                                    SymId::FETCH,
                                    &[kv],
                                    Context::Scalar,
                                );
                                vm.heap.release(to2);
                                match fr {
                                    Some(Ok(v)) => {
                                        let d = v.is_defined(&vm.heap);
                                        if d {
                                            prefetched_tag_val = Some(v);
                                        } else {
                                            vm.heap.release(v);
                                        }
                                        d
                                    }
                                    Some(Err(e)) => {
                                        vm.heap.release(kv);
                                        vm.heap.release(tie_obj);
                                        return Err(e);
                                    }
                                    None => false,
                                }
                            }
                            None => false,
                        },
                    };
                    vm.heap.release(kv);
                    vm.heap.release(tie_obj);
                    if found { Some(n.as_str()) } else { None }
                } else {
                    match vm.heap.get(tags_id) {
                        Some(HeapObj::Hash(m))
                            if m.get(n.as_str()).is_some_and(|v| v.is_defined(&vm.heap)) =>
                        {
                            Some(n.as_str())
                        }
                        _ => None,
                    }
                }
            } else {
                None
            }
        } else {
            None
        };
        if let Some(tag) = tag_opt {
            let tag_vals = resolve_export_tag(
                vm,
                tag,
                explicit_colon_tag.is_some(),
                prefetched_tag_val.take(),
            )?;
            to_export.extend(tag_vals);
            continue;
        }
        to_export.push(n);
    }
    let _ = seen;
    for sym in to_export {
        export_single_symbol(vm, from_pkg, to_pkg, &sym, Some(&allowed))?;
    }
    Ok(())
}

fn push_default_export(vm: &mut Vm, pkg: SymId, name: &str) {
    if vm.module_reg_err.is_some() {
        return;
    }
    if let Err(e) = vm.check_stash_write_allowed(pkg, "EXPORT") {
        vm.module_reg_err = Some(e);
        return;
    }
    let arr_id = vm.get_global_array(pkg, SymId::EXPORT);
    if vm.is_readonly(arr_id)
        || vm.is_readonly_match_array(arr_id)
        || shared_is_readonly(vm, arr_id)
    {
        vm.module_reg_err = Some(vm.err_at("Modification of a read-only value attempted"));
        return;
    }
    if let Some(tie_obj) = vm.tied_arrays.get_live(arr_id, &vm.heap) {
        vm.heap.retain(tie_obj);
        let sv = vm.heap.alloc_str(name.to_owned());
        let res = call_tied_inc_method(vm, tie_obj, "PUSH", &[sv]);
        vm.heap.release(sv);
        vm.heap.release(tie_obj);
        match res {
            Ok(Some(rv)) => vm.heap.release(rv),
            Ok(None) => {}
            Err(e) => vm.module_reg_err = Some(e),
        }
        return;
    }
    let sv = vm.heap.alloc_str(name.to_owned());
    if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(arr_id) {
        arr.push(sv);
    } else {
        vm.heap.release(sv);
    }
}

fn register_native(vm: &mut Vm, pkg: SymId, name: &str, f: NativeFn, default_export: bool) {
    if vm.module_reg_err.is_some() {
        return;
    }
    if let Err(e) = vm.check_stash_write_allowed(pkg, name) {
        vm.module_reg_err = Some(e);
        return;
    }
    if default_export {
        push_default_export(vm, pkg, name);
        if vm.module_reg_err.is_some() {
            return;
        }
    }
    let sym = vm.interner.intern(name);
    vm.register_native_sub(pkg, sym, f);
}

fn register_const(vm: &mut Vm, pkg: SymId, name: &str, val: Value, default_export: bool) {
    if vm.module_reg_err.is_some() {
        vm.heap.release(val);
        return;
    }
    if let Err(e) = vm.check_stash_write_allowed(pkg, name) {
        vm.heap.release(val);
        vm.module_reg_err = Some(e);
        return;
    }
    if default_export {
        push_default_export(vm, pkg, name);
        if vm.module_reg_err.is_some() {
            vm.heap.release(val);
            return;
        }
    }
    let sym = vm.interner.intern(name);
    vm.register_constant_sub(pkg, sym, val);
    vm.heap.release(val);
}

#[cold]
#[inline(never)]
fn run_embedded_module_source(vm: &mut Vm, src: &str, file: &str, pkg: SymId) -> bool {
    if vm.module_reg_err.is_some() {
        return false;
    }
    let saved_hints = vm.save_and_clear_live_hints();
    let res = vm.run_source_in_file(src, file, pkg);
    vm.restore_and_release_live_hints(saved_hints);
    match res {
        Ok(v) => {
            vm.heap.release(v);
            true
        }
        Err(e) => {
            vm.module_reg_err = Some(e);
            false
        }
    }
}

#[cold]
#[inline(never)]
fn register_export_ok(vm: &mut Vm, pkg: SymId, names: &[&str]) {
    if vm.module_reg_err.is_some() {
        return;
    }
    if let Err(e) = vm.check_stash_write_allowed(pkg, "EXPORT_OK") {
        vm.module_reg_err = Some(e);
        return;
    }
    let ok_id = vm.get_global_array(pkg, SymId::EXPORT_OK);
    if vm.is_readonly(ok_id)
        || vm.is_readonly_match_array(ok_id)
        || shared_is_readonly(vm, ok_id)
    {
        vm.module_reg_err = Some(vm.err_at("Modification of a read-only value attempted"));
        return;
    }
    for &nm in names {
        if let Some(tie_obj) = vm.tied_arrays.get_live(ok_id, &vm.heap) {
            vm.heap.retain(tie_obj);
            let sv = vm.heap.alloc_str(nm.to_owned());
            let res = call_tied_inc_method(vm, tie_obj, "PUSH", &[sv]);
            vm.heap.release(sv);
            vm.heap.release(tie_obj);
            match res {
                Ok(Some(rv)) => vm.heap.release(rv),
                Ok(None) => {}
                Err(e) => {
                    vm.module_reg_err = Some(e);
                    return;
                }
            }
            continue;
        }
        let sv = vm.heap.alloc_str(nm.to_owned());
        if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(ok_id) {
            arr.push(sv);
        } else {
            vm.heap.release(sv);
        }
    }
}

#[cold]
#[inline(never)]
fn register_export_tag(vm: &mut Vm, pkg: SymId, tag: &str, names: &[&str]) {
    if vm.module_reg_err.is_some() {
        return;
    }
    if let Err(e) = vm.check_stash_write_allowed(pkg, "EXPORT_TAGS") {
        vm.module_reg_err = Some(e);
        return;
    }
    let tags_id = vm.get_global_hash(pkg, SymId::EXPORT_TAGS);
    if vm.is_named_capture_hash(tags_id) {
        vm.module_reg_err = Some(vm.err_at("Modification of a read-only value attempted"));
        return;
    }
    if let Err(e) = vm.check_hash_write_allowed(tags_id, tag) {
        vm.module_reg_err = Some(e);
        return;
    }
    let mut vals = Vec::with_capacity(names.len());
    for &n in names {
        vals.push(vm.heap.alloc_str(n.to_owned()));
    }
    let ref_val = vm.heap.alloc_array_ref(vals);
    if let Some(tie_obj) = vm.tied_hashes.get_live(tags_id, &vm.heap) {
        let kv = vm.heap.alloc_str(tag.to_owned());
        let res = call_tied_inc_method(vm, tie_obj, "STORE", &[kv, ref_val]);
        vm.heap.release(kv);
        vm.heap.release(ref_val);
        match res {
            Ok(Some(rv)) => vm.heap.release(rv),
            Ok(None) => {}
            Err(e) => vm.module_reg_err = Some(e),
        }
        return;
    }
    if let Some(HeapObj::Hash(hm)) = vm.heap.get_mut(tags_id) {
        if let Some(old) = hm.insert(tag.to_owned(), ref_val) {
            if old.is_heap() {
                vm.heap.release(old);
            }
        }
    } else {
        vm.heap.release(ref_val);
    }
}

fn check_single_stash_writable(vm: &Vm, pkg: SymId) -> VmResult<()> {
    let Some(hid) = vm.get_global_hash_opt(pkg, SymId::EMPTY) else {
        return Ok(());
    };
    if vm.is_readonly(hid)
        || vm.is_hash_restricted(hid)
        || vm.is_named_capture_hash(hid)
        || vm.tied_hashes.contains_live(hid, &vm.heap)
    {
        vm.check_stash_write_allowed(pkg, "__perlrs_module_init__")?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn check_module_stashes_writable(vm: &mut Vm, mod_name: &str) -> VmResult<()> {
    let pkgs: &[&str] = match mod_name {
        "IO::Handle" | "IO::File" | "IO::Seekable" | "FileHandle" => {
            &["IO::Handle", "IO::File", "IO::Seekable", "FileHandle"]
        }
        "Config" | "Config_heavy.pl" => &["Config"],
        "Tie::RefHash" | "Tie::RefHash::Nestable" => &["Tie::RefHash", "Tie::RefHash::Nestable"],
        "Tie::Array" | "Tie::StdArray" => &["Tie::Array", "Tie::StdArray"],
        "Tie::Hash" | "Tie::StdHash" | "Tie::ExtraHash" => &["Tie::Hash", "Tie::StdHash", "Tie::ExtraHash"],
        "Tie::Scalar" | "Tie::StdScalar" => &["Tie::Scalar", "Tie::StdScalar"],
        "Tie::Handle" | "Tie::StdHandle" => &["Tie::Handle", "Tie::StdHandle"],
        "version" => &["version", "version::regex"],
        "PerlIO" => &["PerlIO", "PerlIO::Layer"],
        "threads::shared" => &["threads::shared", "threads::shared::_LockGuard"],
        "B" => &[
            "B", "B::OBJECT", "B::SV", "B::NULL", "B::SPECIAL", "B::IV", "B::NV", "B::PV",
            "B::RV", "B::PVIV", "B::PVNV", "B::PVMG", "B::GV", "B::CV", "B::HV", "B::AV",
            "B::IO", "B::REGEXP", "B::OP",
        ],
        _ => &[mod_name],
    };
    for &p in pkgs {
        let sym = vm.interner.intern(p);
        check_single_stash_writable(vm, sym)?;
    }
    Ok(())
}

fn register_native_if_absent(vm: &mut Vm, pkg: SymId, name: &str, f: NativeFn, default_export: bool) {
    let sym = vm.interner.intern(name);
    if vm.find_sub_in_pkg(pkg, sym).is_none() {
        register_native(vm, pkg, name, f, default_export);
    }
}

fn is_native_sub_fn(vm: &Vm, cv: Value, expected: NativeFn) -> bool {
    let Some(id) = cv.as_heap() else {
        return false;
    };
    let Some(HeapObj::Closure { func_id, .. }) = vm.heap.get(id) else {
        return false;
    };
    if (*func_id & 0x8000_0000) == 0 {
        return false;
    }
    let nidx = (*func_id & 0x7FFF_FFFF) as usize;
    matches!(
        vm.native_entries.get(nidx),
        Some(crate::vm::SubEntry::Native(f)) if (*f as *const () as usize) == (expected as *const () as usize)
    )
}

fn is_default_core_pragma_fn(vm: &Vm, mod_name: &str, negated: bool, cv: Value) -> bool {
    let expected: NativeFn = match (mod_name, negated) {
        ("strict", false) => strict_import,
        ("strict", true) => strict_unimport,
        ("warnings", false) => warnings_import,
        ("warnings", true) => warnings_unimport,
        ("utf8", false) => utf8_import,
        ("utf8", true) => utf8_unimport,
        ("integer", false) => integer_import,
        ("integer", true) => integer_unimport,
        ("feature", false) => feature_import,
        ("feature", true) => feature_unimport,
        _ => return false,
    };
    is_native_sub_fn(vm, cv, expected)
}

#[cold]
#[inline(never)]
fn resolve_module_hook_method(
    vm: &mut Vm,
    mod_pkg: SymId,
    method_sym: SymId,
) -> Option<(Value, SymId)> {
    let mro = vm.linear_isa(mod_pkg);
    for cls in mro {
        if let Some(cv) = vm.find_sub_in_pkg(cls, method_sym) {
            if cls == SymId::UNIVERSAL
                && mod_pkg != SymId::UNIVERSAL
                && is_native_sub_fn(vm, cv, universal_import)
            {
                continue;
            }
            return Some((cv, cls));
        }
    }
    None
}

#[cold]
#[inline(never)]
fn call_module_hook_method(
    vm: &mut Vm,
    mod_name: &str,
    cv: Value,
    args: Option<Vec<Value>>,
) -> VmResult<()> {
    let mut call_args = Vec::with_capacity(args.as_ref().map_or(1, |a| a.len() + 1));
    call_args.push(vm.heap.alloc_str(mod_name.to_owned()));
    if let Some(extra) = args {
        call_args.extend(extra);
    }
    let saved_list = std::mem::take(&mut vm.list_buf);
    let saved_lw = vm.list_written;
    vm.heap.retain(cv);
    let res = vm.call_value(cv, call_args, Context::Void);
    vm.heap.release(cv);
    for v in vm.list_buf.drain(..) {
        vm.heap.release(v);
    }
    vm.list_buf = saved_list;
    vm.list_written = saved_lw;
    let r = res?;
    vm.heap.release(r);
    Ok(())
}

#[inline(never)]
fn register_builtin_pragma_module(vm: &mut Vm, mod_name: &str, inc_key: &str) -> VmResult<bool> {
    if !matches!(
        mod_name,
        "strict" | "warnings" | "utf8" | "vars" | "feature" | "integer" | "bytes"
            | "overload" | "subs" | "lib" | "base" | "parent" | "constant" | "if"
            | "mro" | "Getopt::Std" | "Getopt::Long" | "PerlIO::scalar"
            | "PerlIO::encoding" | "PerlIO::via" | "PerlIO::mmap" | "File::Glob"
            | "locale" | "charnames" | "less" | "filetest" | "sort" | "sigtrap" | "fields"
            | "attributes" | "Attribute::Handlers" | "encoding"
            | "Tie::Array" | "Tie::StdArray"
            | "Tie::Hash" | "Tie::StdHash" | "Tie::ExtraHash"
            | "Tie::RefHash" | "Tie::RefHash::Nestable"
            | "Tie::Scalar" | "Tie::StdScalar"
            | "Tie::Handle" | "Tie::StdHandle"
            | "version" | "PerlIO" | "Errno" | "NEXT" | "vmsish" | "experimental"
            | "Perl::OSType" | "Math::BigInt" | "bignum" | "threads" | "threads::shared"
    ) {
        return Ok(false);
    }
    check_module_stashes_writable(vm, mod_name)?;
    let val = vm.heap.alloc_str(format!("<pragma:{}>", mod_name));
    let set_res = vm.set_inc_checked(inc_key, val);
    vm.heap.release(val);
    set_res?;
    vm.module_reg_err = None;
    match mod_name {
        "strict" => {
            let pkg = vm.interner.intern("strict");
            register_native_if_absent(vm, pkg, "import", strict_import, false);
            register_native_if_absent(vm, pkg, "unimport", strict_unimport, false);
            let ver_sym = vm.interner.intern("VERSION");
            if !vm.get_global_scalar(pkg, ver_sym).is_defined(&vm.heap) {
                let ver_val = vm.heap.alloc_str("1.12".to_owned());
                vm.set_global_scalar(pkg, ver_sym, ver_val);
            }
        }
        "warnings" => {
            let pkg = SymId::WARNINGS;
            register_native_if_absent(vm, pkg, "import", warnings_import, false);
            register_native_if_absent(vm, pkg, "unimport", warnings_unimport, false);
            register_native_if_absent(vm, pkg, "enabled", warnings_enabled, false);
            register_native_if_absent(vm, pkg, "_enabled_at", warnings_enabled_at, false);
            register_native_if_absent(vm, pkg, "warn", warnings_warn, false);
            register_native_if_absent(vm, pkg, "warnif", warnings_warnif, false);
            register_native_if_absent(vm, pkg, "register_categories", warnings_register_categories, false);
            populate_warnings_bits_hash(vm);
            let ver_sym = vm.interner.intern("VERSION");
            if !vm.get_global_scalar(pkg, ver_sym).is_defined(&vm.heap) {
                let ver_val = vm.heap.alloc_str("1.51".to_owned());
                vm.set_global_scalar(pkg, ver_sym, ver_val);
            }
        }
        "vars" => {
            let pkg = vm.interner.intern("vars");
            register_native_if_absent(vm, pkg, "import", vars_import, false);
        }
        "integer" => {
            let pkg = vm.interner.intern("integer");
            register_native_if_absent(vm, pkg, "import", integer_import, false);
            register_native_if_absent(vm, pkg, "unimport", integer_unimport, false);
        }
        "feature" => {
            let pkg = vm.interner.intern("feature");
            register_native_if_absent(vm, pkg, "import", feature_import, false);
            register_native_if_absent(vm, pkg, "unimport", feature_unimport, false);
            let ver_sym = vm.interner.intern("VERSION");
            if !vm.get_global_scalar(pkg, ver_sym).is_defined(&vm.heap) {
                let ver_val = vm.heap.alloc_str("1.64".to_owned());
                vm.set_global_scalar(pkg, ver_sym, ver_val);
            }
        }
        "locale" => {
            let pkg = vm.interner.intern("locale");
            register_native_if_absent(vm, pkg, "import", locale_import, false);
            register_native_if_absent(vm, pkg, "unimport", locale_unimport, false);
        }
        "filetest" => {
            let pkg = vm.interner.intern("filetest");
            register_native_if_absent(vm, pkg, "import", filetest_import, false);
            register_native_if_absent(vm, pkg, "unimport", filetest_unimport, false);
        }
        "less" => {
            let pkg = vm.interner.intern("less");
            register_native_if_absent(vm, pkg, "import", less_import, false);
            register_native_if_absent(vm, pkg, "unimport", less_unimport, false);
        }
        "sort" => {
            let pkg = vm.interner.intern("sort");
            register_native_if_absent(vm, pkg, "import", sort_import, false);
            register_native_if_absent(vm, pkg, "unimport", sort_unimport, false);
        }
        "base" | "parent" => {
            let pkg = vm.interner.intern(mod_name);
            register_native_if_absent(vm, pkg, "import", base_or_parent_import, false);
        }
        "constant" => {
            let pkg = vm.interner.intern("constant");
            register_native_if_absent(vm, pkg, "import", constant_import, false);
            let ver_sym = vm.interner.intern("VERSION");
            if !vm.get_global_scalar(pkg, ver_sym).is_defined(&vm.heap) {
                let ver_val = vm.heap.alloc_str("1.33".to_owned());
                vm.set_global_scalar(pkg, ver_sym, ver_val);
            }
        }
        "lib" => {
            let pkg = vm.interner.intern("lib");
            register_native_if_absent(vm, pkg, "import", lib_import, false);
            register_native_if_absent(vm, pkg, "unimport", lib_unimport, false);
        }
        "if" => {
            let pkg = vm.interner.intern("if");
            register_native_if_absent(vm, pkg, "import", if_import, false);
            register_native_if_absent(vm, pkg, "unimport", if_unimport, false);
        }
        "subs" => {
            let pkg = vm.interner.intern("subs");
            register_native_if_absent(vm, pkg, "import", subs_import, false);
        }
        "fields" => {
            let pkg = vm.interner.intern("fields");
            register_native_if_absent(vm, pkg, "import", fields_import, false);
        }
        "charnames" => {
            let pkg = vm.interner.intern("charnames");
            register_native_if_absent(vm, pkg, "import", charnames_import, false);
            register_native_if_absent(vm, pkg, "unimport", charnames_unimport, false);
            register_native_if_absent(vm, pkg, "viacode", charnames_viacode, false);
            register_native_if_absent(vm, pkg, "vianame", charnames_vianame, false);
            register_native_if_absent(vm, pkg, "string_vianame", charnames_string_vianame, false);
        }
        "overload" => {
            let pkg = vm.interner.intern("overload");
            register_native_if_absent(vm, pkg, "import", overload_import, false);
            register_native_if_absent(vm, pkg, "unimport", overload_unimport, false);
            register_native_if_absent(vm, pkg, "constant", overload_constant, false);
            register_native_if_absent(vm, pkg, "remove_constant", overload_remove_constant, false);
            register_native_if_absent(vm, pkg, "Overloaded", overload_overloaded, false);
            register_native_if_absent(vm, pkg, "StrVal", overload_strval, false);
            register_native_if_absent(vm, pkg, "AddrRef", overload_addrref, false);
            register_native_if_absent(vm, pkg, "Method", overload_method, false);
            register_native_if_absent(vm, pkg, "_resolve_qr", overload_resolve_qr, false);
        }
        "attributes" => {
            let pkg = vm.interner.intern("attributes");
            register_native(vm, pkg, "get", attributes_get, false);
            register_native(vm, pkg, "reftype", su_reftype, false);
            register_native_if_absent(vm, pkg, "import", attributes_import, false);
            register_native(vm, pkg, "bootstrap", warnings_noop, false);
            register_export_ok(vm, pkg, &["get", "reftype"]);
        }
        "Attribute::Handlers" => {
            run_embedded_module_source(vm, 
                r#"
                package Attribute::Handlers;
                require attributes;
                our $VERSION = '1.01';
                our %HANDLERS;
                our %DEFERRED = (CHECK => [], INIT => [], END => []);
                our %PHASE_DONE;

                sub _parse_attr_spec {
                    my ($raw) = @_;
                    return ('', 0, undef) unless defined $raw;
                    if ($raw =~ /\A\s*([^\s(]+)\((.*)\)\s*\z/s) {
                        return ($1, 1, $2);
                    }
                    $raw =~ s/\A\s+//;
                    $raw =~ s/\s+\z//;
                    return ($raw, 0, undef);
                }

                sub _find_sub_name {
                    my ($pkg, $ref) = @_;
                    no strict 'refs';
                    my $stash = \%{"${pkg}::"};
                    for my $k (keys %$stash) {
                        next if $k =~ /::\z/;
                        my $c = *{"${pkg}::$k"}{CODE};
                        return (*{"${pkg}::$k"}, $k) if defined($c) && $c == $ref;
                    }
                    return ('ANON', undef);
                }

                sub _register_attr_handler {
                    my ($pkg, $ref, $opts_str) = @_;
                    my ($sym, $name) = _find_sub_name($pkg, $ref);
                    return unless defined $name;
                    my %types;
                    my $phase = 'CHECK';
                    my $rawdata = 0;
                    if (defined $opts_str && length $opts_str) {
                        for my $tok (split /[\s,]+/, $opts_str) {
                            next unless length $tok;
                            if ($tok =~ /\A(?:SCALAR|ARRAY|HASH|CODE|ANY)\z/) {
                                $types{$tok} = 1;
                            } elsif ($tok =~ /\A(?:BEGIN|CHECK|INIT|END)\z/) {
                                $phase = $tok;
                            } elsif ($tok eq 'RAWDATA') {
                                $rawdata = 1;
                            }
                        }
                    }
                    $types{ANY} = 1 unless keys %types;
                    $HANDLERS{$pkg}{$name} = {
                        code    => $ref,
                        types   => \%types,
                        phase   => $phase,
                        rawdata => $rawdata,
                    };
                }

                sub _find_handler {
                    my ($pkg, $name, $reftype) = @_;
                    my @queue = ($pkg);
                    my %seen;
                    while (@queue) {
                        my $cur = shift @queue;
                        next if $seen{$cur}++;
                        if (exists $HANDLERS{$cur}{$name}) {
                            my $h = $HANDLERS{$cur}{$name};
                            return $h if $h->{types}{$reftype} || $h->{types}{ANY};
                        }
                        no strict 'refs';
                        push @queue, @{"${cur}::ISA"} if @{"${cur}::ISA"};
                    }
                    if (exists $HANDLERS{UNIVERSAL}{$name}) {
                        my $h = $HANDLERS{UNIVERSAL}{$name};
                        return $h if $h->{types}{$reftype} || $h->{types}{ANY};
                    }
                    return undef;
                }

                sub _decode_data {
                    my ($pkg, $has_parens, $raw, $rawdata) = @_;
                    return undef unless $has_parens;
                    if ($rawdata) {
                        return $raw;
                    }
                    return undef if !defined($raw) || $raw eq '';
                    my @vals = eval "package $pkg; ($raw)";
                    return $raw if $@;
                    return @vals == 1 ? $vals[0] : \@vals;
                }

                sub _dispatch_modify {
                    my ($reftype, $pkg, $ref, @attrs) = @_;
                    my @bad;
                    my ($sym, $subname) = $reftype eq 'CODE' ? _find_sub_name($pkg, $ref) : ('LEXICAL', undef);
                    my ($c_pkg, $file, $line) = caller(1);
                    for my $raw_attr (@attrs) {
                        my ($name, $has_parens, $arg_str) = _parse_attr_spec($raw_attr);
                        if ($reftype eq 'CODE' && $name eq 'ATTR') {
                            _register_attr_handler($pkg, $ref, $arg_str);
                            next;
                        }
                        my $h = _find_handler($pkg, $name, $reftype);
                        if (!defined $h) {
                            push @bad, $raw_attr;
                            next;
                        }
                        my $data = _decode_data($pkg, $has_parens, $arg_str, $h->{rawdata});
                        my $phase = $h->{phase};
                        my $inv = [ $h->{code}, $pkg, $sym, $ref, $name, $data, $phase, $file, $line ];
                        my $gp = defined(${^GLOBAL_PHASE}) ? ${^GLOBAL_PHASE} : '';
                        if ($phase eq 'BEGIN' || $reftype ne 'CODE' || $PHASE_DONE{$phase} || ($phase eq 'CHECK' && $gp eq 'RUN')) {
                            $h->{code}->($pkg, $sym, $ref, $name, $data, $phase, $file, $line);
                        } else {
                            push @{$DEFERRED{$phase}}, $inv;
                        }
                    }
                    return @bad;
                }

                sub _run_phase {
                    my ($phase) = @_;
                    $PHASE_DONE{$phase} = 1;
                    my $list = $DEFERRED{$phase};
                    return unless $list && @$list;
                    my @todo = @$list;
                    @$list = ();
                    for my $item (@todo) {
                        my ($code, @args) = @$item;
                        $code->(@args);
                    }
                }

                # Flush any deferred CHECK/INIT/END handlers at END (LIFO before test.pl END)
                # rather than during `require Attribute::Handlers` when CHECK runs prematurely.
                END {
                    _run_phase('CHECK');
                    _run_phase('INIT');
                    _run_phase('END');
                }

                sub import {
                    my $class = shift;
                    no strict 'refs';
                    no warnings 'once';
                    *UNIVERSAL::MODIFY_CODE_ATTRIBUTES   = sub { return _dispatch_modify('CODE',   @_) } unless defined &UNIVERSAL::MODIFY_CODE_ATTRIBUTES;
                    *UNIVERSAL::MODIFY_SCALAR_ATTRIBUTES = sub { return _dispatch_modify('SCALAR', @_) } unless defined &UNIVERSAL::MODIFY_SCALAR_ATTRIBUTES;
                    *UNIVERSAL::MODIFY_ARRAY_ATTRIBUTES  = sub { return _dispatch_modify('ARRAY',  @_) } unless defined &UNIVERSAL::MODIFY_ARRAY_ATTRIBUTES;
                    *UNIVERSAL::MODIFY_HASH_ATTRIBUTES   = sub { return _dispatch_modify('HASH',   @_) } unless defined &UNIVERSAL::MODIFY_HASH_ATTRIBUTES;
                    return 1;
                }
                1;
                "#,
                "<Attribute/Handlers.pm>",
                SymId::MAIN,
            );
        }
        "Tie::RefHash" | "Tie::RefHash::Nestable" => {
            run_embedded_module_source(vm, 
                r#"
                package Tie::RefHash;
                require Tie::Hash;
                require Scalar::Util;
                our @ISA = ('Tie::Hash');
                sub TIEHASH { my $c = shift; bless [ {}, {}, [] ], $c }
                sub FETCH {
                    my ($s, $k) = @_;
                    if (ref $k) {
                        my $a = Scalar::Util::refaddr($k);
                        return exists $s->[0]{$a} ? $s->[0]{$a}[1] : undef;
                    }
                    return $s->[1]{$k};
                }
                sub STORE {
                    my ($s, $k, $v) = @_;
                    if (ref $k) {
                        $s->[0]{Scalar::Util::refaddr($k)} = [ $k, $v ];
                    } else {
                        $s->[1]{$k} = $v;
                    }
                    return $v;
                }
                sub DELETE {
                    my ($s, $k) = @_;
                    if (ref $k) {
                        my $e = delete $s->[0]{Scalar::Util::refaddr($k)};
                        return $e ? $e->[1] : undef;
                    }
                    return delete $s->[1]{$k};
                }
                sub EXISTS {
                    my ($s, $k) = @_;
                    return ref($k) ? exists $s->[0]{Scalar::Util::refaddr($k)} : exists $s->[1]{$k};
                }
                sub CLEAR { my $s = shift; %{$s->[0]} = (); %{$s->[1]} = (); @{$s->[2]} = (); }
                sub FIRSTKEY {
                    my $s = shift;
                    $s->[2] = [ (map { $_->[0] } values %{$s->[0]}), keys %{$s->[1]} ];
                    return @{$s->[2]} ? shift @{$s->[2]} : undef;
                }
                sub NEXTKEY {
                    my $s = shift;
                    return @{$s->[2]} ? shift @{$s->[2]} : undef;
                }
                sub SCALAR {
                    my $s = shift;
                    return scalar(keys %{$s->[0]}) + scalar(keys %{$s->[1]});
                }
                package Tie::RefHash::Nestable;
                our @ISA = ('Tie::RefHash');
                1;
                "#,
                "<Tie/RefHash.pm>",
                SymId::MAIN,
            );
        }
        "Math::BigInt" => {
            run_embedded_module_source(vm, 
                r#"
                package Math::BigInt;
                use overload
                    '""'  => 'bstr',
                    '0+'  => 'numify',
                    'bool'=> sub { !$_[0]->is_zero },
                    '+'   => sub { $_[0]->copy->badd($_[1]) },
                    '-'   => sub { my ($a,$b,$s)=@_; $s ? Math::BigInt->new($b)->bsub($a) : $a->copy->bsub($b) },
                    '*'   => sub { $_[0]->copy->bmul($_[1]) },
                    '/'   => sub { my ($a,$b,$s)=@_; $s ? Math::BigInt->new($b)->bdiv($a) : $a->copy->bdiv($b) },
                    '%'   => sub { my ($a,$b,$s)=@_; $s ? Math::BigInt->new($b)->bmod($a) : $a->copy->bmod($b) },
                    '**'  => sub { my ($a,$b,$s)=@_; $s ? Math::BigInt->new($b)->bpow($a) : $a->copy->bpow($b) },
                    '<=>' => sub { my ($a,$b,$s)=@_; my $r = $a->bcmp($b); $s ? -$r : $r },
                    'cmp' => sub { my ($a,$b,$s)=@_; my $r = $a->bstr cmp (ref($b) ? "$b" : "$b"); $s ? -$r : $r },
                    fallback => 1;
                sub new {
                    my ($c, $v) = @_;
                    $c = ref($c) || $c;
                    $v = 0 unless defined $v;
                    $v = $v->bstr if ref($v) && eval { $v->can('bstr') };
                    my $s = "$v";
                    $s =~ s/^\s+|\s+$//g;
                    $s =~ s/_//g;
                    if ($s =~ /^([+-]?)0x([0-9a-fA-F]+)$/) { $s = ($1 eq '-' ? '-' : '') . hex($2); }
                    elsif ($s =~ /^([+-]?)0b([01]+)$/) { $s = ($1 eq '-' ? '-' : '') . oct("0b$2"); }
                    $s =~ s/^\+//;
                    $s = '0' if $s eq '' || $s eq '-0';
                    bless { v => $s }, $c;
                }
                sub copy { my $s = shift; bless { v => $s->{v} }, ref($s) }
                sub bstr { $_[0]->{v} }
                sub numify { 0 + $_[0]->{v} }
                sub sign { my $v = $_[0]->{v}; return $v =~ /^-/ ? '-' : '+' }
                sub is_zero { $_[0]->{v} eq '0' ? 1 : 0 }
                sub is_neg { $_[0]->{v} =~ /^-/ ? 1 : 0 }
                sub is_pos { ($_[0]->{v} ne '0' && $_[0]->{v} !~ /^-/) ? 1 : 0 }
                sub is_nan { $_[0]->{v} eq 'NaN' ? 1 : 0 }
                sub is_inf { $_[0]->{v} =~ /^[+-]?inf$/i ? 1 : 0 }
                sub babs { my $s = shift; $s->{v} =~ s/^-//; $s }
                sub bneg { my $s = shift; return $s if $s->{v} eq '0'; if ($s->{v} =~ /^-/) { $s->{v} =~ s/^-// } else { $s->{v} = '-' . $s->{v} } $s }
                sub badd { my ($s,$o)=@_; $s->{v} = '' . (int($s->{v}) + int(ref($o) ? $o->{v} : $o)); $s }
                sub bsub { my ($s,$o)=@_; $s->{v} = '' . (int($s->{v}) - int(ref($o) ? $o->{v} : $o)); $s }
                sub bmul { my ($s,$o)=@_; $s->{v} = '' . (int($s->{v}) * int(ref($o) ? $o->{v} : $o)); $s }
                sub bdiv { my ($s,$o)=@_; my $d = int(ref($o) ? $o->{v} : $o); my $q = int(int($s->{v}) / $d); my $r = int($s->{v}) % $d; $s->{v} = "$q"; return wantarray ? ($s, Math::BigInt->new($r)) : $s }
                sub bmod { my ($s,$o)=@_; $s->{v} = '' . (int($s->{v}) % int(ref($o) ? $o->{v} : $o)); $s }
                sub bpow { my ($s,$o)=@_; $s->{v} = '' . int(int($s->{v}) ** int(ref($o) ? $o->{v} : $o)); $s }
                sub bcmp { my ($s,$o)=@_; my $ov = ref($o) ? $o->{v} : "$o"; return (0 + $s->{v}) <=> (0 + $ov) }
                sub as_hex { my $v = int($_[0]->{v}); $v < 0 ? sprintf('-0x%x', -$v) : sprintf('0x%x', $v) }
                sub as_bin { my $v = int($_[0]->{v}); $v < 0 ? sprintf('-0b%b', -$v) : sprintf('0b%b', $v) }
                sub as_oct { my $v = int($_[0]->{v}); $v < 0 ? sprintf('-0%o', -$v) : sprintf('0%o', $v) }
                sub from_hex { my ($c,$h)=@_; $c->new($h) }
                sub from_bin { my ($c,$b)=@_; $c->new($b) }
                sub from_oct { my ($c,$o)=@_; $c->new(oct($o)) }
                sub blsft { my ($s,$n)=@_; $s->{v} = '' . (int($s->{v}) << int(ref($n) ? $n->{v} : $n)); $s }
                sub brsft { my ($s,$n)=@_; $s->{v} = '' . (int($s->{v}) >> int(ref($n) ? $n->{v} : $n)); $s }
                sub band { my ($s,$o)=@_; $s->{v} = '' . (int($s->{v}) & int(ref($o) ? $o->{v} : $o)); $s }
                sub bior { my ($s,$o)=@_; $s->{v} = '' . (int($s->{v}) | int(ref($o) ? $o->{v} : $o)); $s }
                sub bxor { my ($s,$o)=@_; $s->{v} = '' . (int($s->{v}) ^ int(ref($o) ? $o->{v} : $o)); $s }
                1;
                "#,
                "<Math/BigInt.pm>",
                SymId::MAIN,
            );
        }
        "threads" => {
            let thr_pkg = vm.interner.intern("threads");
            register_native(vm, thr_pkg, "_use_os_threads", threads_use_os_threads_native, false);
            register_native(vm, thr_pkg, "_current_tid", threads_current_tid_native, false);
            register_native(vm, thr_pkg, "_os_is_running", threads_os_is_running_native, false);
            register_native(vm, thr_pkg, "_os_is_joinable", threads_os_is_joinable_native, false);
            register_native(vm, thr_pkg, "_os_is_detached", threads_os_is_detached_native, false);
            register_native(vm, thr_pkg, "_os_error", threads_os_error_native, false);
            register_native(vm, thr_pkg, "_os_list_tids", threads_os_list_tids_native, false);
            register_native(vm, thr_pkg, "_os_ctx", threads_os_ctx_native, false);
            let pre_globs = snapshot_internal_plex_globs(vm);
            run_embedded_module_source(vm, 
                r#"
                package threads;
                our $VERSION = '2.26';
                our $threads = 1;
                sub all () { 0 }
                sub running () { 1 }
                sub joinable () { 2 }
                use overload
                    '==' => 'equal',
                    '!=' => sub { !$_[0]->equal($_[1]) },
                    '""' => 'stringify',
                    '0+' => 'tid',
                    'bool' => sub { 1 },
                    fallback => 1;
                my $NEXT_TID = 1;
                my $CUR_TID = 0;
                our $DEFAULT_STACK = 65536;
                our $EXIT_MODE = 'normal';
                our $STRINGIFY = 0;
                my %THREADS;
                my $MAIN_THR = bless {
                    tid => 0, state => 'running', ctx => 'scalar', res => [],
                    err => undef, stack => 0, exit => 'normal', detached => 0, joined => 0,
                }, 'threads';

                sub import {
                    my $class = shift;
                    my $caller = caller;
                    my $export_yield = 0;
                    while (@_) {
                        my $opt = shift;
                        next unless defined $opt;
                        if ($opt eq 'yield') { $export_yield = 1; }
                        elsif ($opt eq 'stringify') { $STRINGIFY = 1; }
                        elsif ($opt eq 'exit') { $EXIT_MODE = shift // 'normal'; }
                        elsif ($opt eq 'stack_size' || $opt eq 'stack') { $DEFAULT_STACK = shift // $DEFAULT_STACK; }
                        elsif ($opt eq 'all' || $opt eq 'running' || $opt eq 'joinable') {
                            no strict 'refs';
                            *{"${caller}::$opt"} = \&{"threads::$opt"};
                        }
                    }
                    no strict 'refs';
                    *{"${caller}::async"} = \&async;
                    *{"${caller}::yield"} = \&yield if $export_yield;
                    return 1;
                }

                sub _create_impl {
                    my $caller_override;
                    if (@_ && !ref($_[0]) && defined($_[0]) && $_[0] =~ /^\x00CALLER:(.*)$/s) {
                        shift;
                        $caller_override = $1;
                    }
                    my $class = shift;
                    $class = ref($class) || $class || 'threads';
                    my $opts = (ref($_[0]) eq 'HASH') ? shift : {};
                    my $entry = shift;
                    my @args = @_;

                    my $ctx = $opts->{context};
                    if (!defined $ctx) {
                        if ($opts->{list}) { $ctx = 'list'; }
                        elsif ($opts->{scalar}) { $ctx = 'scalar'; }
                        elsif ($opts->{void}) { $ctx = 'void'; }
                        else {
                            my $wa = wantarray;
                            $ctx = !defined($wa) ? 'void' : $wa ? 'list' : 'scalar';
                        }
                    }
                    my $stack = defined($opts->{stack_size}) ? $opts->{stack_size}
                              : defined($opts->{stack}) ? $opts->{stack} : $DEFAULT_STACK;
                    my $exit_mode = $opts->{exit} // $EXIT_MODE;
                    my $tid = $NEXT_TID++;
                    my $self = bless {
                        tid      => $tid,
                        state    => 'running',
                        ctx      => $ctx,
                        res      => [],
                        err      => undef,
                        stack    => $stack,
                        exit     => $exit_mode,
                        detached => 0,
                        joined   => 0,
                    }, $class;
                    $THREADS{$tid} = $self;

                    my $code;
                    if (ref($entry) eq 'CODE') {
                        $code = $entry;
                    } elsif (defined $entry && !ref($entry) && length($entry)) {
                        my $caller = (defined($caller_override) && length($caller_override)) ? $caller_override : (caller || 'main');
                        my $fq = ($entry =~ /::/) ? $entry : "${caller}::$entry";
                        no strict 'refs';
                        $code = \&{$fq} if defined &{$fq};
                    }

                    my $saved_curr = defined(&main::curr_test) ? main::curr_test() : undef;
                    $self->{code} = $code;
                    $self->{args} = \@args;
                    $self->{saved_curr} = $saved_curr;
                    $self->{pending} = 1;
                    return $self;
                }

                sub async (&;@) {
                    unshift @_, 'threads';
                    return wantarray ? threads::create(@_) : defined(wantarray) ? scalar(threads::create(@_)) : do { threads::create(@_); return };
                }

                sub _join_impl {
                    my $self = shift;
                    die "Thread already joined\n" if $self->{joined};
                    die "Cannot join a detached thread\n" if $self->{detached};
                    $self->{joined} = 1;
                    $self->{state} = 'joined';
                    delete $THREADS{$self->{tid}};
                    if (wantarray) {
                        return @{$self->{res}};
                    }
                    if ($self->{ctx} eq 'list') {
                        return @{$self->{res}} ? $self->{res}[-1] : undef;
                    }
                    return $self->{res}[0];
                }

                sub _detach_impl {
                    my $self = shift;
                    $self->{detached} = 1;
                    $self->{state} = 'detached';
                    delete $THREADS{$self->{tid}};
                    return $self;
                }

                sub tid {
                    my $self = shift;
                    return ref($self) ? $self->{tid} : threads::_current_tid();
                }

                sub self {
                    my $t = threads::_current_tid();
                    return $MAIN_THR if $t == 0;
                    return $THREADS{$t} if defined $THREADS{$t};
                    return bless {
                        tid => $t, state => 'running', ctx => threads::_os_ctx($t), res => [],
                        err => undef, stack => $DEFAULT_STACK, exit => $EXIT_MODE, detached => 0, joined => 0,
                    }, 'threads';
                }

                sub list {
                    my ($class, $which) = @_;
                    $which = 0 unless defined $which;
                    if (threads::_use_os_threads()) {
                        my @tids = threads::_os_list_tids($which);
                        return map {
                            $THREADS{$_} // bless {
                                tid => $_, state => 'running', ctx => threads::_os_ctx($_), res => [],
                                err => undef, stack => $DEFAULT_STACK, exit => $EXIT_MODE, detached => 0, joined => 0,
                            }, 'threads'
                        } @tids;
                    }
                    my @out;
                    for my $tid (sort { $a <=> $b } keys %THREADS) {
                        my $t = $THREADS{$tid};
                        next if $t->{detached} || $t->{joined};
                        if ($which == 0) { push @out, $t; }
                        elsif ($which == 1 && $t->{state} eq 'running') { push @out, $t; }
                        elsif ($which == 2 && $t->{state} eq 'joinable') { push @out, $t; }
                    }
                    return @out;
                }

                sub exit {
                    my ($self, $status) = @_;
                    my $mode = ref($self) ? ($self->{exit} // $EXIT_MODE) : $EXIT_MODE;
                    my $ct = threads::_current_tid();
                    if ($ct != 0 || (defined $status && $status eq 'threads_only') || $mode eq 'threads_only') {
                        die "__THREADS_EXIT__\n";
                    }
                    CORE::exit(defined $status ? $status : 0);
                }

                sub equal {
                    my ($a, $b) = @_;
                    return (ref($a) && ref($b) && $a->tid == $b->tid) ? 1 : 0;
                }

                sub wantarray {
                    my $self = shift;
                    my $ct = threads::_current_tid();
                    my $c = ref($self) ? $self->{ctx}
                          : threads::_use_os_threads() ? threads::_os_ctx($ct)
                          : ($THREADS{$ct} ? $THREADS{$ct}{ctx} : 'scalar');
                    return $c eq 'list' ? 1 : $c eq 'scalar' ? '' : undef;
                }

                sub context {
                    my $self = shift;
                    my $ct = threads::_current_tid();
                    return ref($self) ? $self->{ctx}
                         : threads::_use_os_threads() ? threads::_os_ctx($ct)
                         : ($THREADS{$ct} ? $THREADS{$ct}{ctx} : 'scalar');
                }

                sub is_running  { return 0 unless ref($_[0]); return threads::_use_os_threads() ? threads::_os_is_running($_[0]->{tid}) : ($_[0]->{state} eq 'running' ? 1 : 0); }
                sub is_joinable { return 0 unless ref($_[0]); return threads::_use_os_threads() ? threads::_os_is_joinable($_[0]->{tid}) : ($_[0]->{state} eq 'joinable' && !$_[0]->{detached} && !$_[0]->{joined} ? 1 : 0); }
                sub is_detached { return 0 unless ref($_[0]); return threads::_use_os_threads() ? threads::_os_is_detached($_[0]->{tid}) : ($_[0]->{detached} ? 1 : 0); }
                sub object      { my ($c, $tid) = @_; return undef unless defined $tid; return $MAIN_THR if $tid == 0; return $THREADS{$tid} if defined $THREADS{$tid}; if (threads::_use_os_threads() && (threads::_os_is_running($tid) || threads::_os_is_joinable($tid))) { return bless { tid => $tid, state => 'running', ctx => threads::_os_ctx($tid), res => [], err => undef, stack => $DEFAULT_STACK, exit => $EXIT_MODE, detached => 0, joined => 0 }, 'threads'; } return undef; }
                sub error       { return undef unless ref($_[0]); return threads::_use_os_threads() ? threads::_os_error($_[0]->{tid}) : $_[0]->{err}; }
                sub kill        { my ($self, $sig) = @_; return $self; }
                sub get_stack_size { ref($_[0]) ? $_[0]->{stack} : $DEFAULT_STACK }
                sub set_stack_size { my ($self, $sz) = @_; $DEFAULT_STACK = $sz if defined $sz; return $DEFAULT_STACK; }
                sub stringify {
                    my $self = shift;
                    return $STRINGIFY ? $self->{tid} : sprintf('threads=SCALAR(0x%x)', $self->{tid} + 1);
                }
                1;
                "#,
                "<threads.pm>",
                SymId::MAIN,
            );
            register_native(vm, thr_pkg, "create", threads_create_native, false);
            register_native(vm, thr_pkg, "new", threads_create_native, false);
            register_native(vm, thr_pkg, "join", threads_join_native, false);
            register_native(vm, thr_pkg, "detach", threads_detach_native, false);
            register_native(vm, thr_pkg, "yield", threads_yield_native, false);
            record_new_threads_internal_globs(vm, &pre_globs);
        }
        "threads::shared" => {
            let ts_pkg = vm.interner.intern("threads::shared");
            ensure_shared_proxy_packages(vm);
            let pre_globs = snapshot_internal_plex_globs(vm);
            run_embedded_module_source(vm, 
                r#"
                package threads::shared;
                require Scalar::Util;
                our $VERSION = '1.62';
                our @EXPORT = qw(share shared_clone is_shared cond_wait cond_timedwait cond_signal cond_broadcast bless lock);

                sub import {
                    my $class = shift;
                    my $caller = caller;
                    my @syms = @_ ? @_ : @EXPORT;
                    no strict 'refs';
                    for my $s (@syms) {
                        next unless defined $s;
                        $s =~ s/^&//;
                        if (defined &{"threads::shared::$s"}) {
                            *{"${caller}::$s"} = \&{"threads::shared::$s"};
                            threads::shared::_copy_export_proto($caller, $s);
                        }
                    }
                    return 1;
                }

                sub shared_clone ($) {
                    my $item = shift;
                    my $r = ref($item);
                    return $item unless $r;
                    my $cls = Scalar::Util::blessed($item);
                    my $rt = Scalar::Util::reftype($item);
                    my $copy;
                    if ($rt eq 'ARRAY') {
                        $copy = [];
                        threads::shared::_mark_shared($copy);
                        @$copy = map { shared_clone($_) } @$item;
                    } elsif ($rt eq 'HASH') {
                        $copy = {};
                        threads::shared::_mark_shared($copy);
                        for my $k (keys %$item) {
                            $copy->{$k} = shared_clone($item->{$k});
                        }
                    } elsif ($rt eq 'SCALAR' || $rt eq 'REF') {
                        my $v;
                        threads::shared::_mark_shared(\$v);
                        $v = shared_clone($$item);
                        $copy = \$v;
                    } else {
                        $copy = $item;
                    }
                    threads::shared::bless($copy, $cls) if defined $cls;
                    return $copy;
                }

                sub cond_wait (\[$@%];\[$@%]) {
                    my ($condvar, $lockvar) = @_ >= 2 ? ($_[0], $_[1]) : ($_[0], $_[0]);
                    return threads::shared::_cond_wait_native($condvar, $lockvar);
                }
                sub cond_timedwait (\[$@%]$;\[$@%]) {
                    my ($condvar, $timeout, $lockvar) = @_ >= 3 ? ($_[0], $_[1], $_[2]) : ($_[0], $_[1], $_[0]);
                    return threads::shared::_cond_timedwait_native($condvar, $timeout, $lockvar);
                }
                sub cond_signal (\[$@%]) {
                    return threads::shared::_cond_signal_native($_[0]);
                }
                sub cond_broadcast (\[$@%]) {
                    return threads::shared::_cond_broadcast_native($_[0]);
                }
                sub bless ($;$) {
                    my $pkg = @_ >= 2 && defined($_[1]) ? $_[1] : scalar caller;
                    return threads::shared::_bless_native($_[0], $pkg);
                }
                sub _lock_guard {
                    my ($ref) = @_;
                    threads::shared::_lock_acquire($ref);
                    return CORE::bless([$ref], 'threads::shared::_LockGuard');
                }
                sub MODIFY_SCALAR_ATTRIBUTES {
                    my ($pkg, $ref, @attrs) = @_;
                    my @bad;
                    for my $a (@attrs) {
                        if ($a eq 'shared') { threads::shared::_mark_shared($ref); }
                        else { push @bad, $a; }
                    }
                    return @bad;
                }
                sub MODIFY_ARRAY_ATTRIBUTES  { goto &MODIFY_SCALAR_ATTRIBUTES }
                sub MODIFY_HASH_ATTRIBUTES   { goto &MODIFY_SCALAR_ATTRIBUTES }
                package threads::shared::_LockGuard;
                sub DESTROY {
                    my ($self) = @_;
                    threads::shared::_lock_release($self->[0]) if $self && defined $self->[0];
                }
                package threads::shared;
                1;
                "#,
                "<threads/shared.pm>",
                SymId::MAIN,
            );
            record_new_threads_internal_globs(vm, &pre_globs);
            register_native(vm, ts_pkg, "share", ts_share, false);
            register_native(vm, ts_pkg, "is_shared", ts_is_shared, false);
            register_native(vm, ts_pkg, "lock", ts_lock, false);
            register_native(vm, ts_pkg, "_copy_export_proto", ts_copy_export_proto, false);
            let lock_s = vm.interner.intern("lock");
            vm.set_sub_proto_cache(ts_pkg, lock_s, r"\[$@%&*]".to_owned());
            register_native(vm, ts_pkg, "_lock_acquire", ts_lock_acquire, false);
            register_native(vm, ts_pkg, "_mark_shared", ts_mark_shared, false);
            register_native(vm, ts_pkg, "_lock_release", ts_lock_release, false);
            register_native(vm, ts_pkg, "_lock_count", ts_lock_count, false);
            register_native(vm, ts_pkg, "_cond_unlock", ts_cond_unlock, false);
            register_native(vm, ts_pkg, "_cond_relock", ts_cond_relock, false);
            register_native(vm, ts_pkg, "_cond_wait_native", ts_cond_wait_native, false);
            register_native(vm, ts_pkg, "_cond_timedwait_native", ts_cond_timedwait_native, false);
            register_native(vm, ts_pkg, "_cond_signal_native", ts_cond_signal_native, false);
            register_native(vm, ts_pkg, "_cond_broadcast_native", ts_cond_broadcast_native, false);
            register_native(vm, ts_pkg, "_bless_native", ts_bless_native, false);
        }
        "Tie::Array" | "Tie::StdArray" => {
            run_embedded_module_source(vm, 
                r#"
                package Tie::Array;
                sub TIEARRAY { my $c = shift; bless [], $c }
                sub FETCHSIZE { scalar @{$_[0]} }
                sub STORESIZE { $#{$_[0]} = $_[1] - 1 }
                sub STORE { $_[0]->[$_[1]] = $_[2] }
                sub FETCH { $_[0]->[$_[1]] }
                sub CLEAR { $_[0]->STORESIZE(0) }
                sub POP {
                    my $self = shift;
                    my $newsize = $self->FETCHSIZE - 1;
                    return undef if $newsize < 0;
                    my $val = $self->FETCH($newsize);
                    $self->STORESIZE($newsize);
                    return $val;
                }
                sub PUSH {
                    my $o = shift;
                    my $i = $o->FETCHSIZE;
                    $o->STORE($i++, shift) while @_;
                    return $i;
                }
                sub SHIFT {
                    my $self = shift;
                    my $s = $self->FETCHSIZE;
                    return undef unless $s;
                    my $val = $self->FETCH(0);
                    for (my $i = 1; $i < $s; $i++) {
                        $self->STORE($i - 1, $self->FETCH($i));
                    }
                    $self->STORESIZE($s - 1);
                    return $val;
                }
                sub UNSHIFT {
                    my $o = shift;
                    my $n = scalar @_;
                    my $s = $o->FETCHSIZE;
                    for (my $i = $s - 1; $i >= 0; $i--) {
                        $o->STORE($i + $n, $o->FETCH($i));
                    }
                    for (my $i = 0; $i < $n; $i++) {
                        $o->STORE($i, $_[$i]);
                    }
                    return $s + $n;
                }
                sub EXISTS { exists $_[0]->[$_[1]] }
                sub DELETE { delete $_[0]->[$_[1]] }
                sub EXTEND {}
                sub SPLICE {
                    my $o = shift;
                    my $sz = $o->FETCHSIZE;
                    my $off = @_ ? shift : 0;
                    $off += $sz if $off < 0;
                    my $len = @_ ? shift : $sz - $off;
                    $len = $sz - $off + $len if $len < 0;
                    my @res;
                    for (my $i = 0; $i < $len && $off + $i < $sz; $i++) {
                        push @res, $o->FETCH($off + $i);
                    }
                    my @tail;
                    for (my $i = $off + $len; $i < $sz; $i++) {
                        push @tail, $o->FETCH($i);
                    }
                    my $pos = $off;
                    for my $v (@_, @tail) {
                        $o->STORE($pos++, $v);
                    }
                    $o->STORESIZE($pos);
                    return wantarray ? @res : $res[-1];
                }
                package Tie::StdArray;
                our @ISA = ('Tie::Array');
                sub TIEARRAY { my $c = shift; bless [], $c }
                sub FETCHSIZE { scalar @{$_[0]} }
                sub STORESIZE { $#{$_[0]} = $_[1] - 1 }
                sub STORE { $_[0]->[$_[1]] = $_[2] }
                sub FETCH { $_[0]->[$_[1]] }
                sub CLEAR { @{$_[0]} = () }
                sub POP { pop @{$_[0]} }
                sub PUSH { my $o = shift; push @$o, @_ }
                sub SHIFT { shift @{$_[0]} }
                sub UNSHIFT { my $o = shift; unshift @$o, @_ }
                sub EXISTS { exists $_[0]->[$_[1]] }
                sub DELETE { delete $_[0]->[$_[1]] }
                sub EXTEND {}
                sub SPLICE { my $o = shift; my $off = @_ ? shift : 0; my $len = @_ ? shift : (@$o - $off); splice @$o, $off, $len, @_ }
                1;
                "#,
                "<Tie/Array.pm>",
                SymId::MAIN,
            );
        }
        "Tie::Hash" | "Tie::StdHash" | "Tie::ExtraHash" => {
            run_embedded_module_source(vm, 
                r#"
                package Tie::Hash;
                sub TIEHASH { my $c = shift; bless {}, $c }
                sub STORE { $_[0]->{$_[1]} = $_[2] }
                sub FETCH { $_[0]->{$_[1]} }
                sub FIRSTKEY { my $a = scalar keys %{$_[0]}; each %{$_[0]} }
                sub NEXTKEY { each %{$_[0]} }
                sub EXISTS { exists $_[0]->{$_[1]} }
                sub DELETE { delete $_[0]->{$_[1]} }
                sub CLEAR { %{$_[0]} = () }
                sub SCALAR { scalar %{$_[0]} }
                package Tie::StdHash;
                our @ISA = ('Tie::Hash');
                package Tie::ExtraHash;
                our @ISA = ('Tie::Hash');
                sub TIEHASH { my $c = shift; my $s = [{}, @_]; bless $s, $c }
                sub STORE { $_[0][0]{$_[1]} = $_[2] }
                sub FETCH { $_[0][0]{$_[1]} }
                sub FIRSTKEY { my $a = scalar keys %{$_[0][0]}; each %{$_[0][0]} }
                sub NEXTKEY { each %{$_[0][0]} }
                sub EXISTS { exists $_[0][0]{$_[1]} }
                sub DELETE { delete $_[0][0]{$_[1]} }
                sub CLEAR { %{$_[0][0]} = () }
                sub SCALAR { scalar %{$_[0][0]} }
                1;
                "#,
                "<Tie/Hash.pm>",
                SymId::MAIN,
            );
        }
        "Tie::Scalar" | "Tie::StdScalar" => {
            run_embedded_module_source(vm, 
                r#"
                package Tie::Scalar;
                sub TIESCALAR { my $c = shift; my $v = shift; bless \$v, $c }
                sub FETCH { ${$_[0]} }
                sub STORE { ${$_[0]} = $_[1] }
                package Tie::StdScalar;
                our @ISA = ('Tie::Scalar');
                1;
                "#,
                "<Tie/Scalar.pm>",
                SymId::MAIN,
            );
        }
        "Tie::Handle" | "Tie::StdHandle" => {
            run_embedded_module_source(vm, 
                r#"
                package Tie::Handle;
                sub TIEHANDLE {
                    my $c = shift;
                    my $self = $c->new(@_);
                    return $self;
                }
                sub new {
                    my $pkg = shift;
                    $pkg->TIEHANDLE(@_);
                }
                sub PRINT {
                    my $self = shift;
                    if ($self->can('WRITE') != \&WRITE) {
                        my $buf = join(defined $, ? $, : '', @_);
                        $buf .= $\ if defined $\;
                        return $self->WRITE($buf, length($buf), 0);
                    }
                    return undef;
                }
                sub PRINTF {
                    my $self = shift;
                    my $fmt = shift;
                    return $self->PRINT(sprintf($fmt, @_));
                }
                sub READLINE { undef }
                sub GETC {
                    my $self = shift;
                    my $buf;
                    return $buf if $self->READ($buf, 1);
                    return undef;
                }
                sub READ { undef }
                sub WRITE { undef }
                sub EOF { 1 }
                sub TELL { -1 }
                sub SEEK { 0 }
                sub FILENO { undef }
                sub CLOSE { 1 }
                sub BINMODE { 1 }
                sub OPEN { 1 }
                package Tie::StdHandle;
                our @ISA = ('Tie::Handle');
                use Symbol ();
                sub TIEHANDLE {
                    my $class = shift;
                    my $fh = Symbol::gensym();
                    my $self = bless $fh, $class;
                    $self->OPEN(@_) if @_;
                    return $self;
                }
                sub OPEN {
                    my $self = shift;
                    return open($self, @_);
                }
                sub EOF { eof($_[0]) }
                sub TELL { tell($_[0]) }
                sub FILENO { fileno($_[0]) }
                sub SEEK { my $self = shift; seek($self, $_[0], $_[1]) }
                sub CLOSE { close($_[0]) }
                sub BINMODE { my $self = shift; @_ ? binmode($self, $_[0]) : binmode($self) }
                sub WRITE { my $self = shift; my $len = $_[1]; my $off = $_[2] // 0; syswrite($self, $_[0], $len, $off) }
                sub PRINT { my $self = shift; print $self @_ }
                sub PRINTF { my $self = shift; printf $self @_ }
                sub READ { my $self = shift; my $len = $_[1]; my $off = $_[2] // 0; read($self, $_[0], $len, $off) }
                sub READLINE { my $self = shift; wantarray ? <$self> : scalar <$self> }
                sub GETC { getc($_[0]) }
                1;
                "#,
                "<Tie/Handle.pm>",
                SymId::MAIN,
            );
        }
        "version" => {
            ensure_core_version_loaded(vm);
        }
        "PerlIO" => {
            run_embedded_module_source(vm, 
                r#"
                package PerlIO::Layer;
                sub find {
                    my ($c, $name) = @_;
                    return bless { name => $name }, $c if $name =~ /^(?:unix|stdio|perlio|crlf|raw|utf8|bytes|scalar|pop|mmap)$/;
                    return undef;
                }
                sub NoWarnings { 0 }
                package PerlIO;
                1;
                "#,
                "<PerlIO.pm>",
                SymId::MAIN,
            );
            let perlio_pkg = vm.interner.intern("PerlIO");
            register_native(vm, perlio_pkg, "get_layers", perlio_get_layers, false);
        }
        "PerlIO::encoding" => {
            let pkg = vm.interner.intern("PerlIO::encoding");
            let fb_sym = vm.interner.intern("fallback");
            let _ = vm.set_global_scalar_checked(pkg, fb_sym, Value::from_i48_unchecked(0x0001));
        }
        "PerlIO::via" | "PerlIO::mmap" => {
            let pkg = vm.interner.intern(mod_name);
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
        }
        "File::Glob" => {
            let pkg = vm.interner.intern("File::Glob");
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            register_native(vm, pkg, "bsd_glob", file_glob_bsd_glob, false);
            register_native(vm, pkg, "glob", file_glob_bsd_glob, false);
            register_native(vm, pkg, "csh_glob", file_glob_bsd_glob, false);
            let glob_consts: [(&str, i64); 13] = [
                ("GLOB_ERR", 0x0010),
                ("GLOB_LIMIT", 0x2000),
                ("GLOB_MARK", 0x0008),
                ("GLOB_NOCASE", 0x1000),
                ("GLOB_NOCHECK", 0x0010),
                ("GLOB_NOSORT", 0x0020),
                ("GLOB_BRACE", 0x0080),
                ("GLOB_NOMAGIC", 0x0200),
                ("GLOB_QUOTE", 0x0400),
                ("GLOB_TILDE", 0x0800),
                ("GLOB_CSH", 0x1a80),
                ("GLOB_ALPHASORT", 0x0000),
                ("GLOB_ERROR", 0),
            ];
            for (cname, cval) in glob_consts {
                register_const(vm, pkg, cname, Value::from_i48_unchecked(cval), false);
            }
            register_export_ok(
                vm,
                pkg,
                &[
                    "bsd_glob", "glob", "csh_glob", "GLOB_ERR", "GLOB_LIMIT", "GLOB_MARK",
                    "GLOB_NOCASE", "GLOB_NOCHECK", "GLOB_NOSORT", "GLOB_BRACE", "GLOB_NOMAGIC",
                    "GLOB_QUOTE", "GLOB_TILDE", "GLOB_CSH", "GLOB_ALPHASORT", "GLOB_ERROR",
                ],
            );
            register_export_tag(
                vm,
                pkg,
                "bsd_glob",
                &[
                    "bsd_glob", "GLOB_ERR", "GLOB_LIMIT", "GLOB_MARK", "GLOB_NOCASE",
                    "GLOB_NOCHECK", "GLOB_NOSORT", "GLOB_BRACE", "GLOB_NOMAGIC", "GLOB_QUOTE",
                    "GLOB_TILDE", "GLOB_CSH", "GLOB_ALPHASORT",
                ],
            );
            register_export_tag(
                vm,
                pkg,
                "glob",
                &[
                    "glob", "csh_glob", "bsd_glob", "GLOB_ERR", "GLOB_LIMIT", "GLOB_MARK",
                    "GLOB_NOCASE", "GLOB_NOCHECK", "GLOB_NOSORT", "GLOB_BRACE", "GLOB_NOMAGIC",
                    "GLOB_QUOTE", "GLOB_TILDE", "GLOB_CSH", "GLOB_ALPHASORT",
                ],
            );
        }
        "Errno" => {
            let saved_err = vm.get_global_scalar(SymId::MAIN, SymId::OS_ERR);
            vm.heap.retain(saved_err);
            let mut errno_subs = String::new();
            for &(ename, ecode) in crate::platform::errno_table() {
                errno_subs.push_str(&format!("                sub {ename} () {{ {ecode} }}\n"));
            }
            let errno_src = format!(
                r#"
                package Errno;
                our @EXPORT_OK = qw(
                    EPERM ENOENT ESRCH EINTR EIO ENXIO E2BIG ENOEXEC EBADF ECHILD
                    ENOMEM EACCES EFAULT EBUSY EEXIST EXDEV ENODEV ENOTDIR EISDIR
                    EINVAL ENFILE EMFILE ENOTTY EFBIG ENOSPC ESPIPE EROFS EMLINK
                    EPIPE EDOM ERANGE EAGAIN EWOULDBLOCK EOPNOTSUPP EADDRINUSE
                    EADDRNOTAVAIL ECONNRESET ETIMEDOUT ECONNREFUSED ELOOP
                    ENAMETOOLONG ENOTEMPTY ENOSYS
                );
                our %EXPORT_TAGS = (POSIX => \@EXPORT_OK);
{errno_subs}                my %_MAP = map {{ $_ => Errno->can($_)->() }} @EXPORT_OK;
                sub TIEHASH {{ bless {{}} }}
                sub FETCH {{
                    my ($self, $errname) = @_;
                    return 0 unless exists $_MAP{{$errname}};
                    return ($! == $_MAP{{$errname}}) ? ($! + 0) : 0;
                }}
                sub EXISTS {{
                    my ($self, $errname) = @_;
                    return exists $_MAP{{$errname}} ? 1 : 0;
                }}
                sub FIRSTKEY {{ my $a = scalar keys %_MAP; each %_MAP }}
                sub NEXTKEY {{ each %_MAP }}
                sub SCALAR {{ scalar %_MAP }}
                sub STORE {{ require Carp; Carp::confess("ERRNO hash is read only!") }}
                sub DELETE {{ require Carp; Carp::confess("ERRNO hash is read only!") }}
                sub CLEAR {{ require Carp; Carp::confess("ERRNO hash is read only!") }}
                tie %!, 'Errno' unless tied %!;
                1;
                "#
            );
            run_embedded_module_source(vm, &errno_src, "<Errno.pm>", SymId::MAIN);
            vm.set_global_scalar(SymId::MAIN, SymId::OS_ERR, saved_err);
            vm.heap.release(saved_err);
            let errno_pkg = vm.interner.intern("Errno");
            register_native_if_absent(vm, errno_pkg, "import", exporter_import, false);
        }
        "Perl::OSType" => {
            run_embedded_module_source(vm, 
                r#"
                package Perl::OSType;
                our @EXPORT_OK = qw(os_type is_os_type);
                sub os_type {
                    my $os = shift // $^O;
                    return 'Windows' if $os =~ /^(?:MSWin32|NetWare|symbian)$/i;
                    return 'VMS' if $os =~ /^VMS$/i;
                    return 'Unix';
                }
                sub is_os_type {
                    my ($type, $os) = @_;
                    return 0 unless defined $type;
                    return os_type($os) eq $type ? 1 : 0;
                }
                1;
                "#,
                "<Perl/OSType.pm>",
                SymId::MAIN,
            );
            let pkg = vm.interner.intern("Perl::OSType");
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
        }
        "experimental" => {
            let pkg = vm.interner.intern("experimental");
            register_native_if_absent(vm, pkg, "import", experimental_import, false);
            register_native_if_absent(vm, pkg, "unimport", experimental_unimport, false);
            let ver_sym = vm.interner.intern("VERSION");
            if !vm.get_global_scalar(pkg, ver_sym).is_defined(&vm.heap) {
                let ver_val = vm.heap.alloc_str("0.025".to_owned());
                vm.set_global_scalar(pkg, ver_sym, ver_val);
            }
        }
        "vmsish" => {
            run_embedded_module_source(vm, 
                "package vmsish; sub import { 1 } sub unimport { 1 } 1;",
                "<vmsish.pm>",
                SymId::MAIN,
            );
        }
        "NEXT" => {
            run_embedded_module_source(vm, "package NEXT; 1;", "<NEXT.pm>", SymId::MAIN);
        }
        _ => {}
    }
    if let Some(e) = vm.module_reg_err.take() {
        let _ = vm.remove_inc_checked(inc_key);
        return Err(e);
    }
    Ok(true)
}

#[cold]
#[inline(never)]
fn read_inc_hook_source(vm: &mut Vm, ret_items: &[Value], _inc_key: &str) -> VmResult<String> {
    let mut out = String::new();
    let mut idx = 0usize;

    // 1. Optional leading scalar ref `\$prefix`
    if let Some(&first) = ret_items.get(idx) {
        if let Some(tid) = first.as_ref_target(&vm.heap) {
            match vm.heap.get(tid) {
                Some(HeapObj::ScalarCell(_)) => {
                    let v = vm.read_cell_maybe_tied(tid)?;
                    let s = v.to_perl_string(&vm.heap, &vm.interner);
                    let next_len = out.len().saturating_add(s.len());
                    if let Err(e) = vm
                        .check_str_budget(next_len)
                        .and_then(|()| vm.check_heap_budget_add(next_len))
                    {
                        drop(s);
                        vm.heap.release(v);
                        return Err(e);
                    }
                    out.push_str(&s);
                    drop(s);
                    vm.heap.release(v);
                    idx += 1;
                }
                Some(HeapObj::Str(s)) => {
                    let next_len = out.len().saturating_add(s.len());
                    vm.check_str_budget(next_len)?;
                    vm.check_heap_budget_add(next_len)?;
                    if let Some(HeapObj::Str(s)) = vm.heap.get(tid) {
                        out.push_str(s);
                    }
                    idx += 1;
                }
                _ => {}
            }
        }
    }

    // 2. Optional filehandle (`IoObj`, `Glob` with `io`, or ref to `Glob`/`IoObj`)
    let mut fh_lines: Option<Vec<String>> = None;
    let mut fh_lines_bytes: usize = 0;
    if let Some(&item) = ret_items.get(idx) {
        let io_id_opt = item.as_heap().and_then(|id| match vm.heap.get(id) {
            Some(HeapObj::Io(_)) => Some(id),
            Some(HeapObj::Glob(g)) => g.io,
            Some(HeapObj::Ref(tid)) => match vm.heap.get(*tid) {
                Some(HeapObj::Io(_)) => Some(*tid),
                Some(HeapObj::Glob(g)) => g.io,
                _ => None,
            },
            _ => None,
        });
        if let Some(io_id) = io_id_opt {
            let mut lines = Vec::new();
            loop {
                let live_so_far = out.capacity().saturating_add(fh_lines_bytes);
                vm.check_in_memory_read_budget_extra(
                    io_id,
                    None,
                    false,
                    Some(b"\n"),
                    live_so_far,
                )?;
                let mut line = String::new();
                let rem_str_budget = vm
                    .budget
                    .max_str_bytes
                    .saturating_sub(out.len().saturating_add(fh_lines_bytes));
                let got = match vm.heap.get_mut(io_id) {
                    Some(HeapObj::Io(io)) => match io.read_line_into_capped(&mut line, rem_str_budget) {
                        Ok(b) => b,
                        Err(e) if e.kind() == std::io::ErrorKind::OutOfMemory => {
                            return Err("Out of memory during string extend\n".to_owned());
                        }
                        Err(_) => false,
                    },
                    _ => false,
                };
                if got {
                    fh_lines_bytes = fh_lines_bytes.saturating_add(line.capacity());
                    let total_so_far = out.len().saturating_add(fh_lines_bytes);
                    vm.check_str_budget(total_so_far)?;
                    vm.check_heap_budget_add(out.capacity().saturating_add(fh_lines_bytes))?;
                    lines.push(line);
                } else {
                    break;
                }
            }
            fh_lines = Some(lines);
            idx += 1;
        }
    }

    // 3. Optional generator or filter coderef (`Closure`, optionally followed by `$state`)
    if let Some(&item) = ret_items.get(idx) {
        let is_code = item
            .as_heap()
            .and_then(|id| vm.heap.get(id))
            .is_some_and(|o| matches!(o, HeapObj::Closure { .. }));
        if is_code {
            let topic_sym = vm.interner.intern("_");
            let state_opt = ret_items.get(idx + 1).copied();
            let saved_topic = vm.localize_global_scalar_for_scope(SymId::MAIN, topic_sym, Value::UNDEF);
            if let Some(lines) = fh_lines.take() {
                // Filter coderef: called once per line with line in `$_`
                for line in lines {
                    let lv = vm.heap.alloc_str(line);
                    vm.set_global_scalar(SymId::MAIN, topic_sym, lv);
                    vm.heap.release(lv);
                    let mut call_args = vec![Value::ZERO];
                    if let Some(st) = state_opt {
                        vm.heap.retain(st);
                        call_args.push(st);
                    }
                    vm.heap.retain(item);
                    let res = vm.call_value(item, call_args, Context::Scalar);
                    let rv = match res {
                        Ok(v) => v,
                        Err(e) => {
                            vm.restore_global_scalar_for_scope(SymId::MAIN, topic_sym, saved_topic);
                            return Err(e);
                        }
                    };
                    let keep = !rv.is_defined(&vm.heap) || rv.is_truthy(&vm.heap);
                    vm.heap.release(rv);
                    if keep {
                        let cur = vm.get_global_scalar(SymId::MAIN, topic_sym);
                        if cur.is_defined(&vm.heap) {
                            let s = cur.to_perl_string(&vm.heap, &vm.interner);
                            let next_len = out.len().saturating_add(s.len());
                            if let Err(e) = vm
                                .check_str_budget(next_len)
                                .and_then(|()| vm.check_heap_budget_add(next_len))
                            {
                                drop(s);
                                vm.restore_global_scalar_for_scope(SymId::MAIN, topic_sym, saved_topic);
                                return Err(e);
                            }
                            out.push_str(&s);
                        }
                    } else {
                        break;
                    }
                }
            } else {
                // Generator coderef: repeatedly populates `$_` and returns truthy until EOF
                for _ in 0..100_000 {
                    let empty = vm.heap.alloc_str(String::new());
                    vm.set_global_scalar(SymId::MAIN, topic_sym, empty);
                    vm.heap.release(empty);
                    let mut call_args = vec![Value::ZERO];
                    if let Some(st) = state_opt {
                        vm.heap.retain(st);
                        call_args.push(st);
                    }
                    vm.heap.retain(item);
                    let res = vm.call_value(item, call_args, Context::Scalar);
                    let rv = match res {
                        Ok(v) => v,
                        Err(e) => {
                            vm.restore_global_scalar_for_scope(SymId::MAIN, topic_sym, saved_topic);
                            return Err(e);
                        }
                    };
                    let keep = rv.is_truthy(&vm.heap);
                    vm.heap.release(rv);
                    if !keep {
                        break;
                    }
                    let cur = vm.get_global_scalar(SymId::MAIN, topic_sym);
                    if cur.is_defined(&vm.heap) {
                        let s = cur.to_perl_string(&vm.heap, &vm.interner);
                        let next_len = out.len().saturating_add(s.len());
                        if let Err(e) = vm
                            .check_str_budget(next_len)
                            .and_then(|()| vm.check_heap_budget_add(next_len))
                        {
                            drop(s);
                            vm.restore_global_scalar_for_scope(SymId::MAIN, topic_sym, saved_topic);
                            return Err(e);
                        }
                        out.push_str(&s);
                    }
                }
            }
            vm.restore_global_scalar_for_scope(SymId::MAIN, topic_sym, saved_topic);
            return Ok(out);
        }
    }

    if let Some(lines) = fh_lines {
        if out.is_empty() && lines.len() == 1 {
            out = lines.into_iter().next().unwrap();
        } else {
            for l in lines {
                let next_len = out.len().saturating_add(l.len());
                vm.check_str_budget(next_len)?;
                vm.check_heap_budget_add(
                    out.capacity()
                        .max(next_len)
                        .saturating_add(fh_lines_bytes),
                )?;
                out.push_str(&l);
            }
        }
    } else if out.is_empty() && idx < ret_items.len() {
        // Fallback: plain string source
        if ret_items[idx].is_defined(&vm.heap) {
            let s = ret_items[idx].to_perl_string(&vm.heap, &vm.interner);
            vm.check_str_budget(s.len())?;
            vm.check_heap_budget_add(s.len())?;
            out.push_str(&s);
        }
    }
    Ok(out)
}

fn is_native_module(name: &str) -> bool {
    matches!(
        name,
        "Exporter"
            | "warnings"
            | "mro"
            | "bytes"
            | "Symbol"
            | "UNIVERSAL"
            | "utf8"
            | "B"
            | "Filter::Util::Call"
            | "re"
            | "Hash::Util"
            | "Text::ParseWords"
            | "IO::Handle"
            | "IO::File"
            | "IO::Seekable"
            | "FileHandle"
            | "Tie::Hash::NamedCapture"
            | "Scalar::Util"
            | "List::Util"
            | "Time::HiRes"
            | "Fcntl"
            | "Socket"
            | "IO::Socket::INET"
            | "IO::Socket::UNIX"
            | "POSIX"
            | "JSON"
            | "JSON::PP"
            | "JSON::XS"
            | "Carp"
            | "open"
            | "Devel::Peek"
            | "File::Temp"
            | "File::Basename"
            | "File::Spec"
            | "File::Spec::Functions"
            | "File::Path"
            | "Cwd"
            | "Data::Dumper"
            | "File::Copy"
            | "deprecate"
            | "IPC::SysV"
            | "Config"
            | "Config_heavy.pl"
            | "Test::More"
            | "Unicode::UCD"
            | "Unicode::Normalize"
            | "Encode"
            | "Storable"
            | "Digest::MD5"
    )
}

#[cold]
#[inline(never)]
fn try_load_native_module(vm: &mut Vm, mod_name: &str, inc_key: &str) -> VmResult<bool> {
    if !is_native_module(mod_name) {
        return Ok(false);
    }
    check_module_stashes_writable(vm, mod_name)?;
    let extra_keys: &[&str] = match mod_name {
        "IO::Handle" | "IO::File" | "IO::Seekable" | "FileHandle" => {
            &["IO/Handle.pm", "IO/File.pm", "IO/Seekable.pm", "FileHandle.pm"]
        }
        _ => &[],
    };
    let mut inserted_keys: Vec<String> = Vec::with_capacity(1 + extra_keys.len());
    let val = vm.heap.alloc_str(format!("<native:{}>", mod_name));
    let set_res = vm.set_inc_checked(inc_key, val);
    vm.heap.release(val);
    set_res?;
    inserted_keys.push(inc_key.to_owned());
    for &ek in extra_keys {
        if ek == inc_key {
            continue;
        }
        let already = match vm.has_inc_checked(ek) {
            Ok(b) => b,
            Err(e) => {
                for k in &inserted_keys {
                    let _ = vm.remove_inc_checked(k);
                }
                return Err(e);
            }
        };
        if !already {
            let ev = vm.heap.alloc_str(format!("<native:{}>", ek));
            let er = vm.set_inc_checked(ek, ev);
            vm.heap.release(ev);
            if let Err(e) = er {
                for k in &inserted_keys {
                    let _ = vm.remove_inc_checked(k);
                }
                return Err(e);
            }
            inserted_keys.push(ek.to_owned());
        }
    }
    vm.module_reg_err = None;
    let registered = register_native_module(vm, mod_name);
    if registered && vm.module_reg_err.is_none() {
        let default_ver = match mod_name {
            "Fcntl" => Some("1.14"),
            "POSIX" => Some("1.97"),
            "Cwd" => Some("3.80"),
            "File::Spec" | "File::Spec::Functions" => Some("3.80"),
            "File::Path" => Some("2.18"),
            "File::Basename" => Some("2.85"),
            "File::Copy" => Some("2.35"),
            "File::Glob" => Some("1.33"),
            "Scalar::Util" | "List::Util" => Some("1.55"),
            "IO" | "IO::Handle" | "IO::File" | "IO::Seekable" | "IO::Select" => Some("1.46"),
            "IO::Socket" | "IO::Socket::INET" | "IO::Socket::UNIX" => Some("1.46"),
            "Socket" => Some("2.031"),
            "Errno" => Some("1.33"),
            "B" => Some("1.82"),
            "Data::Dumper" => Some("2.179"),
            "Devel::Peek" => Some("1.30"),
            "Encode" => Some("3.08"),
            "Hash::Util" => Some("0.25"),
            "Time::HiRes" => Some("1.9767"),
            "Digest::MD5" => Some("2.58"),
            "Digest::SHA" => Some("6.02"),
            "MIME::Base64" => Some("3.16"),
            "Filter::Util::Call" => Some("1.60"),
            "IPC::SysV" => Some("2.09"),
            "XSLoader" => Some("0.30"),
            "DynaLoader" => Some("1.50"),
            "SDBM_File" => Some("1.15"),
            "Tie::Hash::NamedCapture" => Some("0.13"),
            "PerlIO::scalar" => Some("0.31"),
            "attributes" => Some("0.33"),
            "mro" => Some("1.25_001"),
            "re" => Some("0.41"),
            "threads" => Some("2.26"),
            "threads::shared" => Some("1.62"),
            "Unicode::UCD" => Some("0.75"),
            "Unicode::Normalize" => Some("1.28"),
            "Storable" => Some("3.23"),
            _ => None,
        };
        if let Some(ver_str) = default_ver {
            let pkg = vm.interner.intern(mod_name);
            let ver_sym = vm.interner.intern("VERSION");
            let cur = vm.get_global_scalar(pkg, ver_sym);
            if cur.is_undef() {
                let ver_val = vm.heap.alloc_str_slice(ver_str);
                if let Err(e) = vm.set_global_scalar_checked(pkg, ver_sym, ver_val) {
                    vm.module_reg_err = Some(e);
                }
                vm.heap.release(ver_val);
            }
        }
    }
    if let Some(e) = vm.module_reg_err.take() {
        for k in &inserted_keys {
            let _ = vm.remove_inc_checked(k);
        }
        return Err(e);
    }
    debug_assert!(
        registered,
        "is_native_module out of sync with register_native_module for {}",
        mod_name
    );
    Ok(registered)
}

#[cold]
#[inline(never)]
fn register_native_module(vm: &mut Vm, name: &str) -> bool {
    let pkg = vm.interner.intern(name);
    let matched = match name {
        "Exporter" => {
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            register_native_if_absent(vm, pkg, "export_ok_tags", exporter_export_ok_tags, false);
            register_native_if_absent(vm, pkg, "export_tags", exporter_export_tags, false);
            register_export_ok(vm, pkg, &["import", "export_ok_tags", "export_tags"]);
            true
        }
        "warnings" => {
            register_native_if_absent(vm, pkg, "import", warnings_import, false);
            register_native_if_absent(vm, pkg, "unimport", warnings_unimport, false);
            register_native(vm, pkg, "enabled", warnings_enabled, false);
            register_native(vm, pkg, "_enabled_at", warnings_enabled_at, false);
            register_native(vm, pkg, "warn", warnings_warn, false);
            register_native(vm, pkg, "warnif", warnings_warnif, false);
            register_native(vm, pkg, "register_categories", warnings_register_categories, false);
            let ver_sym = vm.interner.intern("VERSION");
            if !vm.get_global_scalar(pkg, ver_sym).is_defined(&vm.heap) {
                let ver_val = vm.heap.alloc_str("1.51".to_owned());
                vm.set_global_scalar(pkg, ver_sym, ver_val);
            }
            populate_warnings_bits_hash(vm);
            true
        }
        "mro" => {
            register_native_if_absent(vm, pkg, "import", mro_import, false);
            register_native(vm, pkg, "get_linear_isa", mro_get_linear_isa, false);
            register_native(vm, pkg, "set_mro", mro_set_mro, false);
            register_native(vm, pkg, "get_mro", mro_get_mro, false);
            register_native(vm, pkg, "get_pkg_gen", mro_get_pkg_gen, false);
            register_native(vm, pkg, "get_isarev", mro_get_isarev, false);
            register_native(vm, pkg, "is_universal", mro_is_universal, false);
            register_native(vm, pkg, "method_changed_in", mro_invalidate, false);
            register_native(vm, pkg, "invalidate_all_method_caches", mro_invalidate, false);
            true
        }
        "bytes" => {
            register_native_if_absent(vm, pkg, "import", bytes_import, false);
            register_native_if_absent(vm, pkg, "unimport", bytes_unimport, false);
            register_native_if_absent(vm, pkg, "length", bytes_length, false);
            register_native_if_absent(vm, pkg, "substr", bytes_substr, false);
            register_native_if_absent(vm, pkg, "chr", bytes_chr, false);
            register_native_if_absent(vm, pkg, "ord", bytes_ord, false);
            register_native_if_absent(vm, pkg, "index", bytes_index, false);
            register_native_if_absent(vm, pkg, "rindex", bytes_rindex, false);
            true
        }
        "Symbol" => {
            register_native(vm, pkg, "gensym", sym_gensym, true);
            register_native(vm, pkg, "ungensym", warnings_noop, true);
            register_native(vm, pkg, "qualify", sym_qualify, true);
            register_native(vm, pkg, "qualify_to_ref", sym_qualify_to_ref, true);
            register_native(vm, pkg, "geniosym", sym_geniosym, false);
            register_native(vm, pkg, "delete_package", sym_delete_package, false);
            run_embedded_module_source(vm, 
                r#"
                package Symbol;
                our @EXPORT_OK = qw(delete_package geniosym);
                1;
                "#,
                "<Symbol.pm>",
                SymId::MAIN,
            );
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            true
        }
        "UNIVERSAL" => {
            register_native_if_absent(vm, pkg, "import", universal_import, false);
            register_native(vm, pkg, "VERSION", universal_version, false);
            true
        }
        "utf8" => {
            register_native_if_absent(vm, pkg, "import", utf8_import, false);
            register_native_if_absent(vm, pkg, "unimport", utf8_unimport, false);
            register_native(vm, pkg, "native_to_unicode", utf8_identity, false);
            register_native(vm, pkg, "unicode_to_native", utf8_identity, false);
            register_native(vm, pkg, "is_utf8", utf8_true, false);
            register_native(vm, pkg, "upgrade", utf8_upgrade, false);
            register_native(vm, pkg, "downgrade", utf8_downgrade, false);
            register_native(vm, pkg, "encode", utf8_encode, false);
            register_native(vm, pkg, "decode", utf8_decode, false);
            register_native(vm, pkg, "valid", utf8_valid, false);
            true
        }
        _ => register_native_module_extra(vm, name, pkg),
    };
    if matched {
        let import_sym = vm.interner.intern("import");
        if vm.find_sub_in_pkg(pkg, import_sym).is_none() {
            register_native(vm, pkg, "import", exporter_import, false);
        }
    }
    matched
}

#[inline(never)]
fn register_native_module_extra(vm: &mut Vm, name: &str, pkg: SymId) -> bool {
    match name {
        "B" => {
            register_b_module(vm, pkg);
            true
        }
        "Filter::Util::Call" => {
            register_native(vm, pkg, "filter_add", filter_util_add, true);
            register_native(vm, pkg, "filter_del", filter_util_del, true);
            register_native(vm, pkg, "filter_read", filter_util_read, true);
            register_native(vm, pkg, "filter_read_exact", filter_util_read_exact, true);
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            true
        }
        "re" => {
            vm.re_loaded = true;
            register_native_if_absent(vm, pkg, "import", re_import, false);
            register_native_if_absent(vm, pkg, "unimport", re_unimport, false);
            let is_re_sym = vm.interner.intern("is_regexp");
            if vm.find_sub_in_pkg(pkg, is_re_sym).is_none() {
                register_native(vm, pkg, "is_regexp", re_is_regexp, false);
            }
            let pat_sym = vm.interner.intern("regexp_pattern");
            if vm.find_sub_in_pkg(pkg, pat_sym).is_none() {
                register_native(vm, pkg, "regexp_pattern", re_regexp_pattern, false);
            }
            register_native(vm, pkg, "optimization", re_optimization, false);
            register_native(vm, pkg, "regmust", re_regmust, false);
            register_export_ok(vm, pkg, &["is_regexp", "regexp_pattern", "optimization", "regmust"]);
            true
        }
        "Hash::Util" => {
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            register_native(vm, pkg, "_bucket_ratio", hash_util_bucket_ratio, false);
            register_native(vm, pkg, "_num_buckets", hash_util_num_buckets, false);
            register_native(vm, pkg, "_used_buckets", hash_util_used_buckets, false);
            register_native(vm, pkg, "_bucket_info", hash_util_bucket_info, false);
            register_native(vm, pkg, "_lock_keys", hash_util_lock_keys, false);
            register_native(vm, pkg, "_unlock_keys", hash_util_unlock_keys, false);
            register_native(vm, pkg, "_lock_keys_plus", hash_util_lock_keys_plus, false);
            register_native(vm, pkg, "_lock_hash", hash_util_lock_hash, false);
            register_native(vm, pkg, "_unlock_hash", hash_util_unlock_hash, false);
            register_native(vm, pkg, "_lock_value", hash_util_lock_value, false);
            register_native(vm, pkg, "_unlock_value", hash_util_unlock_value, false);
            register_native(vm, pkg, "_lock_hash_recurse", hash_util_lock_hash_recurse, false);
            register_native(vm, pkg, "_unlock_hash_recurse", hash_util_unlock_hash_recurse, false);
            register_native(vm, pkg, "_hash_locked", hash_util_hash_locked, false);
            register_native(vm, pkg, "_legal_keys", hash_util_legal_keys, false);
            register_native(vm, pkg, "_hidden_keys", hash_util_hidden_keys, false);
            register_native(vm, pkg, "_hash_seed", hash_util_hash_seed, false);
            run_embedded_module_source(vm, 
                r#"
                package Hash::Util;
                no warnings 'prototype';
                our @EXPORT_OK = qw(
                    bucket_ratio num_buckets used_buckets bucket_info
                    bucket_array bucket_stats
                    lock_keys unlock_keys lock_keys_plus lock_hash unlock_hash
                    lock_ref_keys unlock_ref_keys lock_ref_keys_plus lock_hashref unlock_hashref
                    lock_value unlock_value lock_ref_value unlock_ref_value
                    lock_hash_recurse unlock_hash_recurse
                    lock_hashref_recurse unlock_hashref_recurse
                    hash_seed hash_value hash_locked hashref_locked
                    hash_unlocked hashref_unlocked all_keys hidden_keys legal_keys
                );
                sub bucket_ratio (\%) { _bucket_ratio($_[0]) }
                sub num_buckets (\%) { _num_buckets($_[0]) }
                sub used_buckets (\%) { _used_buckets($_[0]) }
                sub bucket_info ($) { _bucket_info($_[0]) }
                sub bucket_array ($) { my ($k, $t, $u) = _bucket_info($_[0]); return [ (0) x $t ]; }
                sub bucket_stats ($) { return (); }
                sub hash_seed () { _hash_seed() }
                sub hash_value ($;$) { my $s = $_[0] // ''; my $h = 0; for (unpack('C*', $s)) { $h = ($h * 33 + $_) & 0x7fffffff; } return $h; }
                sub lock_keys (\%;@) { _lock_keys(@_) }
                sub unlock_keys (\%) { _unlock_keys($_[0]) }
                sub lock_keys_plus (\%;@) { _lock_keys_plus(@_) }
                sub lock_ref_keys ($;@) { _lock_keys(@_) }
                sub unlock_ref_keys ($) { _unlock_keys($_[0]) }
                sub lock_ref_keys_plus ($;@) { _lock_keys_plus(@_) }
                sub lock_hash (\%) { _lock_hash($_[0]) }
                sub unlock_hash (\%) { _unlock_hash($_[0]) }
                sub lock_hashref ($) { _lock_hash($_[0]) }
                sub unlock_hashref ($) { _unlock_hash($_[0]) }
                sub lock_value (\%$) { _lock_value($_[0], $_[1]) }
                sub unlock_value (\%$) { _unlock_value($_[0], $_[1]) }
                sub lock_ref_value ($$) { _lock_value($_[0], $_[1]) }
                sub unlock_ref_value ($$) { _unlock_value($_[0], $_[1]) }
                sub hash_locked (\%) { _hash_locked($_[0]) }
                sub hashref_locked ($) { _hash_locked($_[0]) }
                sub hash_unlocked (\%) { !_hash_locked($_[0]) }
                sub hashref_unlocked ($) { !_hash_locked($_[0]) }
                sub lock_hash_recurse (\%) { _lock_hash_recurse($_[0]) }
                sub unlock_hash_recurse (\%) { _unlock_hash_recurse($_[0]) }
                sub lock_hashref_recurse ($) { _lock_hash_recurse($_[0]) }
                sub unlock_hashref_recurse ($) { _unlock_hash_recurse($_[0]) }
                sub all_keys (\%\@\@) { my ($h, $k, $p) = @_; @$k = keys %$h; @$p = _hidden_keys($h); return $h; }
                sub hidden_keys (\%) { _hidden_keys($_[0]) }
                sub legal_keys (\%) { _legal_keys($_[0]) }
                1;
                "#,
                "<Hash/Util.pm>",
                SymId::MAIN,
            );
            true
        }
        "Text::ParseWords" => {
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            run_embedded_module_source(vm, 
                r#"
                package Text::ParseWords;
                our $VERSION = '3.31';
                our @EXPORT = qw(shellwords quotewords nested_quotewords parse_line);
                our @EXPORT_OK = qw(old_shellwords);
                our $PERL_SINGLE_QUOTE = 0;

                sub shellwords {
                    my (@lines) = @_;
                    my @allwords;
                    for (@lines) {
                        next unless defined $_;
                        s/^\s+//;
                        my @words = parse_line('\s+', 0, $_);
                        pop @words if @words && !defined $words[-1];
                        return () unless (@words || !length);
                        push @allwords, @words;
                    }
                    return @allwords;
                }

                sub old_shellwords {
                    local $_ = join('', @_);
                    my @words;
                    s/^\s+//;
                    while (length $_) {
                        my $field = '';
                        while (length $_) {
                            if (s/^"((?:[^"\\]|\\.)*)"//s) {
                                my $snippet = $1;
                                $snippet =~ s/\\(.)/$1/gs;
                                $field .= $snippet;
                            } elsif (s/^'([^']*)'//s) {
                                $field .= $1;
                            } elsif (s/^\\(.)//s) {
                                $field .= $1;
                            } elsif (s/^([^\s\\'"']+)//s) {
                                $field .= $1;
                            } else {
                                last;
                            }
                        }
                        push @words, $field;
                        s/^\s+//;
                    }
                    return @words;
                }

                sub quotewords {
                    my ($delim, $keep, @lines) = @_;
                    my @allwords;
                    for my $line (@lines) {
                        my @words = parse_line($delim, $keep, $line);
                        return () unless (@words || !defined($line) || !length($line));
                        push @allwords, @words;
                    }
                    return @allwords;
                }

                sub nested_quotewords {
                    my ($delim, $keep, @lines) = @_;
                    my @allwords;
                    for my $line (@lines) {
                        my @words = parse_line($delim, $keep, $line);
                        return () unless (@words || !defined($line) || !length($line));
                        push @allwords, \@words;
                    }
                    return @allwords;
                }

                sub parse_line {
                    my ($delimiter, $keep, $line) = @_;
                    return () unless defined $line;
                    my @pieces;
                    my $len = length($line);
                    my $pos = 0;
                    my $delim_re = qr/\A($delimiter)/;
                    my $keep_delims = (defined($keep) && $keep eq 'delimiters') ? 1 : 0;
                    my $keep_quotes = ($keep && !$keep_delims) ? 1 : 0;

                    while ($pos <= $len) {
                        my $word = '';
                        my $saw_token = 0;
                        my $matched_delim;
                        while ($pos < $len) {
                            my $rest = substr($line, $pos);
                            if ($rest =~ $delim_re) {
                                $matched_delim = $1;
                                $pos += length($1);
                                last;
                            }
                            $saw_token = 1;
                            my $ch = substr($line, $pos, 1);
                            if ($ch eq '"') {
                                $pos++;
                                $word .= '"' if $keep_quotes;
                                my $closed = 0;
                                while ($pos < $len) {
                                    my $c = substr($line, $pos, 1);
                                    if ($c eq '\\' && $pos + 1 < $len) {
                                        my $nxt = substr($line, $pos + 1, 1);
                                        $word .= $keep_quotes ? "\\$nxt" : $nxt;
                                        $pos += 2;
                                    } elsif ($c eq '"') {
                                        $word .= '"' if $keep_quotes;
                                        $pos++;
                                        $closed = 1;
                                        last;
                                    } else {
                                        $word .= $c;
                                        $pos++;
                                    }
                                }
                                return () unless $closed;
                            } elsif ($ch eq "'") {
                                $pos++;
                                $word .= "'" if $keep_quotes;
                                my $closed = 0;
                                while ($pos < $len) {
                                    my $c = substr($line, $pos, 1);
                                    if ($PERL_SINGLE_QUOTE && $c eq '\\' && $pos + 1 < $len) {
                                        my $nxt = substr($line, $pos + 1, 1);
                                        $word .= $keep_quotes ? "\\$nxt" : $nxt;
                                        $pos += 2;
                                    } elsif ($c eq "'") {
                                        $word .= "'" if $keep_quotes;
                                        $pos++;
                                        $closed = 1;
                                        last;
                                    } else {
                                        $word .= $c;
                                        $pos++;
                                    }
                                }
                                return () unless $closed;
                            } elsif ($ch eq '\\') {
                                if ($pos + 1 < $len) {
                                    my $nxt = substr($line, $pos + 1, 1);
                                    $word .= $keep_quotes ? "\\$nxt" : $nxt;
                                    $pos += 2;
                                } else {
                                    return ();
                                }
                            } else {
                                $word .= $ch;
                                $pos++;
                            }
                        }
                        if ($saw_token || defined $matched_delim) {
                            push @pieces, ($saw_token ? $word : undef);
                            push @pieces, $matched_delim if $keep_delims && defined $matched_delim;
                        }
                        if ($pos >= $len) {
                            push @pieces, undef if defined $matched_delim && $len > 0 && $delimiter ne '\s+';
                            last;
                        }
                    }
                    return @pieces;
                }
                1;
                "#,
                "<Text/ParseWords.pm>",
                SymId::MAIN,
            );
            true
        }
        "IO::Handle" | "IO::File" | "IO::Seekable" | "FileHandle" => {
            clear_bootstrap_io_file_autoload(vm);
            let seek_pkg = vm.interner.intern("IO::Seekable");
            register_native_if_absent(vm, seek_pkg, "import", exporter_import, false);
            run_embedded_module_source(vm, 
                &r#"
                package IO::Handle;
                sub new { my $c = shift; my $fh; open($fh, '<', \my $s); bless $fh, $c }
                sub autoflush {
                    my $fh = shift;
                    my $old = select($fh);
                    my $prev = $|;
                    $| = @_ ? ($_[0] ? 1 : 0) : 1;
                    select($old);
                    return $prev;
                }
                sub flush { my $fh = shift; my $old = select($fh); local $| = 1; select($old); 1 }
                sub print { my $fh = shift; print $fh @_ }
                sub printf { my $fh = shift; printf $fh @_ }
                sub say { my $fh = shift; print $fh @_, "\n" }
                sub printflush { my $fh = shift; my $old = select($fh); local $| = 1; my $r = print $fh @_; select($old); $r }
                sub getline { my $fh = shift; scalar <$fh> }
                sub getlines { my $fh = shift; <$fh> }
                sub seek { my ($fh, $pos, $whence) = @_; seek($fh, $pos, $whence) }
                sub tell { my ($fh) = @_; tell($fh) }
                sub eof { my ($fh) = @_; eof($fh) }
                sub close { my ($fh) = @_; close($fh) }
                sub fileno { my ($fh) = @_; fileno($fh) }
                sub binmode { my $fh = shift; @_ ? binmode($fh, $_[0]) : binmode($fh) }
                sub opened { my ($fh) = @_; defined fileno($fh) }
                sub DESTROY { }
                sub new_from_fd { my $c = shift; my $fh = $c->new(); $fh->fdopen(@_) ? $fh : undef }
                sub fdopen { my ($fh, $fd, $mode) = @_; $mode //= '<'; open($fh, $mode . '&=', $fd) }
                sub getc { my ($fh) = @_; getc($fh) }
                sub ungetc { my ($fh, $c) = @_; 1 }
                sub gets { my ($fh) = @_; scalar <$fh> }
                sub error { 0 }
                sub clearerr { 0 }
                sub setbuf { }
                sub setvbuf { 0 }
                sub _open_mode_string { my $m = shift; defined $m ? $m : '<' }
                package IO::Seekable;
                our @ISA = ('IO::Handle');
                our @EXPORT = qw(SEEK_SET SEEK_CUR SEEK_END);
                sub SEEK_SET () { 0 }
                sub SEEK_CUR () { 1 }
                sub SEEK_END () { 2 }
                sub seek { my ($fh, $pos, $whence) = @_; seek($fh, $pos, $whence) }
                sub sysseek { my ($fh, $pos, $whence) = @_; sysseek($fh, $pos, $whence) }
                sub tell { my ($fh) = @_; tell($fh) }
                sub getpos { my ($fh) = @_; tell($fh) }
                sub setpos { my ($fh, $pos) = @_; seek($fh, $pos, 0) }
                package IO::File;
                our @ISA = ('IO::Seekable', 'IO::Handle');
                sub new_tmpfile {
                    my $c = shift;
                    require File::Temp;
                    my $fh = File::Temp::tempfile();
                    return defined $fh ? bless($fh, $c) : undef;
                }
                sub _is_numeric_mode {
                    my $m = shift;
                    return 0 unless defined $m;
                    my $s = "$m";
                    return $s =~ /^\d+$/;
                }
                sub _norm_mode {
                    my $m = shift;
                    return '<' unless defined $m;
                    my $s = "$m";
                    my $t = substr($s, 0, 0);
                    my %cm = (
                        'r' => '<', 'rb' => '<', 'w' => '>', 'wb' => '>',
                        'a' => '>>', 'ab' => '>>', 'r+' => '+<', 'r+b' => '+<', 'rb+' => '+<',
                        'w+' => '+>', 'w+b' => '+>', 'wb+' => '+>', 'a+' => '+>>', 'a+b' => '+>>', 'ab+' => '+>>',
                    );
                    return $cm{$s} . $t if exists $cm{$s};
                    return $s;
                }
                sub new {
                    my $c = shift;
                    my $fh;
                    if (@_ >= 2) {
                        if (_is_numeric_mode($_[1])) {
                            (@_ >= 3 ? sysopen($fh, $_[0], $_[1], $_[2]) : sysopen($fh, $_[0], $_[1])) or return undef;
                        } else {
                            my $m = _norm_mode($_[1]);
                            open($fh, $m, $_[0]) or return undef;
                        }
                    }
                    elsif (@_ == 1) { open($fh, $_[0]) or return undef; }
                    else { return $c->SUPER::new(); }
                    return bless $fh, $c;
                }
                sub open {
                    my $self = shift;
                    if (@_ >= 2) {
                        if (_is_numeric_mode($_[1])) {
                            return @_ >= 3 ? sysopen($self, $_[0], $_[1], $_[2]) : sysopen($self, $_[0], $_[1]);
                        }
                        my $m = _norm_mode($_[1]);
                        return open($self, $m, $_[0]);
                    }
                    return open($self, $_[0]);
                }
                package FileHandle;
                our @ISA = ('IO::File');
                1;
                "#
                ,
                "<IO/File.pm>",
                SymId::MAIN,
            );
            true
        }
        "Tie::Hash::NamedCapture" => {
            run_embedded_module_source(vm, 
                r#"
                package Tie::Hash::NamedCapture;
                sub _usage { my ($m, $s) = @_; die "Usage: Tie::Hash::NamedCapture::$m($s)\n"; }
                sub TIEHASH { my $c = shift; my %o = @_; bless \%o, $c }
                sub FETCH { _usage('FETCH', '$key') if @_ != 2; return undef unless defined $_[0]; my $all = ref($_[0]) eq 'HASH' && $_[0]->{all}; return $all ? $-{$_[1]} : $+{$_[1]}; }
                sub STORE { _usage('STORE', '$key, $value') if @_ != 3; die "Modification of a read-only value attempted\n"; }
                sub DELETE { _usage('DELETE', '$key') if @_ != 2; die "Modification of a read-only value attempted\n"; }
                sub CLEAR { _usage('CLEAR', '') if @_ != 1; die "Modification of a read-only value attempted\n"; }
                sub EXISTS { _usage('EXISTS', '$key') if @_ != 2; return undef unless defined $_[0]; return exists $+{$_[1]}; }
                sub FIRSTKEY { _usage('FIRSTKEY', '') if @_ != 1; return undef unless defined $_[0]; my $all = ref($_[0]) eq 'HASH' && $_[0]->{all}; my @k = $all ? keys %- : keys %+; return $k[0]; }
                sub NEXTKEY { _usage('NEXTKEY', '$lastkey') if @_ != 2; return undef unless defined $_[0]; my $all = ref($_[0]) eq 'HASH' && $_[0]->{all}; my @k = $all ? keys %- : keys %+; for (my $i = 0; $i < @k; $i++) { return $k[$i + 1] if $k[$i] eq $_[1]; } return undef; }
                sub SCALAR { _usage('SCALAR', '') if @_ != 1; return undef unless defined $_[0]; return scalar %+; }
                1;
                "#,
                "<Tie/Hash/NamedCapture.pm>",
                SymId::MAIN,
            );
            true
        }
        "Scalar::Util" => {
            register_native(vm, pkg, "blessed", su_blessed, false);
            register_native(vm, pkg, "reftype", su_reftype, false);
            register_native(vm, pkg, "refaddr", su_refaddr, false);
            register_native(vm, pkg, "weaken", su_weaken, false);
            register_native(vm, pkg, "isweak", su_isweak, false);
            register_native(vm, pkg, "unweaken", su_unweaken, false);
            register_native(vm, pkg, "looks_like_number", su_looks_like_number, false);
            register_native(vm, pkg, "dualvar", su_dualvar, false);
            register_native(vm, pkg, "tainted", su_tainted, false);
            register_native(vm, pkg, "isdual", su_isdual, false);
            register_native(vm, pkg, "openhandle", su_openhandle, false);
            register_native(vm, pkg, "readonly", su_readonly, false);
            register_native(vm, pkg, "isvstring", su_isvstring, false);
            register_export_ok(
                vm,
                pkg,
                &[
                    "blessed", "reftype", "refaddr", "weaken", "isweak", "unweaken",
                    "looks_like_number", "dualvar", "tainted", "isdual", "openhandle",
                    "readonly", "isvstring",
                ],
            );
            true
        }
        "List::Util" => {
            register_native(vm, pkg, "min", lu_min, false);
            register_native(vm, pkg, "max", lu_max, false);
            register_native(vm, pkg, "minstr", lu_minstr, false);
            register_native(vm, pkg, "maxstr", lu_maxstr, false);
            register_native(vm, pkg, "sum", lu_sum, false);
            register_native(vm, pkg, "sum0", lu_sum0, false);
            register_native(vm, pkg, "first", lu_first, false);
            register_native(vm, pkg, "any", lu_any, false);
            register_native(vm, pkg, "all", lu_all, false);
            register_native(vm, pkg, "none", lu_none, false);
            register_native(vm, pkg, "uniq", lu_uniq, false);
            register_native(vm, pkg, "uniqnum", lu_uniqnum, false);
            register_native(vm, pkg, "shuffle", lu_shuffle, false);
            register_native(vm, pkg, "reduce", lu_reduce, false);
            register_export_ok(
                vm,
                pkg,
                &[
                    "min", "max", "minstr", "maxstr", "sum", "sum0", "first", "any", "all",
                    "none", "uniq", "uniqnum", "shuffle", "reduce",
                ],
            );
            true
        }
        "Time::HiRes" => {
            register_native(vm, pkg, "time", hr_time, false);
            register_native(vm, pkg, "gettimeofday", hr_gettimeofday, false);
            register_native(vm, pkg, "tv_interval", hr_tv_interval, false);
            register_native(vm, pkg, "sleep", hr_sleep, false);
            register_native(vm, pkg, "usleep", hr_usleep, false);
            register_export_ok(vm, pkg, &["time", "gettimeofday", "tv_interval", "sleep", "usleep"]);
            true
        }
        "Fcntl" => {
            let consts = [
                ("O_RDONLY", crate::platform::O_RDONLY),
                ("O_WRONLY", crate::platform::O_WRONLY),
                ("O_RDWR", crate::platform::O_RDWR),
                ("O_CREAT", crate::platform::O_CREAT),
                ("O_EXCL", crate::platform::O_EXCL),
                ("O_TRUNC", crate::platform::O_TRUNC),
                ("O_APPEND", crate::platform::O_APPEND),
                ("O_NONBLOCK", crate::platform::O_NONBLOCK),
                ("F_DUPFD", crate::platform::F_DUPFD),
                ("F_GETFL", crate::platform::F_GETFL),
                ("F_SETFL", crate::platform::F_SETFL),
                ("SEEK_SET", crate::platform::SEEK_SET),
                ("SEEK_CUR", crate::platform::SEEK_CUR),
                ("SEEK_END", crate::platform::SEEK_END),
                ("LOCK_SH", 1),
                ("LOCK_EX", 2),
                ("LOCK_NB", 4),
                ("LOCK_UN", 8),
                ("S_IFIFO", 0o010000),
                ("S_IFCHR", 0o020000),
                ("S_IFDIR", 0o040000),
                ("S_IFBLK", 0o060000),
                ("S_IFREG", 0o100000),
                ("S_IFLNK", 0o120000),
                ("S_IFSOCK", 0o140000),
            ];
            for (cname, cval) in consts {
                register_const(vm, pkg, cname, Value::from_i48_unchecked(cval as i64), true);
            }
            register_native(vm, pkg, "S_IMODE", fcntl_s_imode, false);
            register_native(vm, pkg, "S_IFMT", fcntl_s_ifmt, true);
            register_native(vm, pkg, "F_GETPIPE_SZ", fcntl_getpipe_sz, false);
            register_native(vm, pkg, "F_SETPIPE_SZ", fcntl_setpipe_sz, false);
            register_export_ok(vm, pkg, &["S_IMODE", "F_GETPIPE_SZ", "F_SETPIPE_SZ"]);
            register_export_tag(vm, pkg, "flock", &["LOCK_SH", "LOCK_EX", "LOCK_NB", "LOCK_UN"]);
            register_export_tag(vm, pkg, "seek", &["SEEK_SET", "SEEK_CUR", "SEEK_END"]);
            register_export_tag(vm, pkg, "mode", &["S_IFMT", "S_IFIFO", "S_IFCHR", "S_IFDIR", "S_IFBLK", "S_IFREG", "S_IFLNK", "S_IFSOCK", "S_IMODE"]);
            true
        }
        "Socket" => {
            let int_consts = [
                ("AF_INET", crate::platform::AF_INET),
                ("AF_UNIX", crate::platform::AF_UNIX),
                ("PF_INET", crate::platform::AF_INET),
                ("PF_UNIX", crate::platform::AF_UNIX),
                ("SOCK_STREAM", crate::platform::SOCK_STREAM),
                ("SOCK_DGRAM", crate::platform::SOCK_DGRAM),
                ("SOL_SOCKET", crate::platform::SOL_SOCKET),
                ("SO_REUSEADDR", crate::platform::SO_REUSEADDR),
                ("SOMAXCONN", 128),
                ("SHUT_RD", crate::platform::SHUT_RD),
                ("SHUT_WR", crate::platform::SHUT_WR),
                ("SHUT_RDWR", crate::platform::SHUT_RDWR),
            ];
            for (cname, cval) in int_consts {
                register_const(vm, pkg, cname, Value::from_i48_unchecked(cval as i64), true);
            }
            let ok_int_consts = [
                ("IPPROTO_IP", 0i64),
                ("IPPROTO_TCP", 6i64),
                ("IPPROTO_UDP", 17i64),
                ("TCP_NODELAY", 1i64),
            ];
            for (cname, cval) in ok_int_consts {
                register_const(vm, pkg, cname, Value::from_i48_unchecked(cval), false);
            }
            register_export_ok(vm, pkg, &["IPPROTO_IP", "IPPROTO_TCP", "IPPROTO_UDP", "TCP_NODELAY"]);
            let inaddr_any = vm.heap.alloc_str(raw_bytes_to_perl_str(&[0, 0, 0, 0]));
            register_const(vm, pkg, "INADDR_ANY", inaddr_any, true);
            let inaddr_loop = vm.heap.alloc_str(raw_bytes_to_perl_str(&[127, 0, 0, 1]));
            register_const(vm, pkg, "INADDR_LOOPBACK", inaddr_loop, true);
            let inaddr_none = vm.heap.alloc_str(raw_bytes_to_perl_str(&[255, 255, 255, 255]));
            register_const(vm, pkg, "INADDR_NONE", inaddr_none, true);
            register_native(vm, pkg, "inet_aton", sock_inet_aton, true);
            register_native(vm, pkg, "inet_ntoa", sock_inet_ntoa, true);
            register_native(vm, pkg, "pack_sockaddr_in", sock_pack_in, true);
            register_native(vm, pkg, "unpack_sockaddr_in", sock_unpack_in, true);
            register_native(vm, pkg, "sockaddr_in", sock_sockaddr_in, true);
            register_native(vm, pkg, "pack_sockaddr_un", sock_pack_un, true);
            register_native(vm, pkg, "unpack_sockaddr_un", sock_unpack_un, true);
            register_native(vm, pkg, "sockaddr_un", sock_sockaddr_un, true);
            register_native(vm, pkg, "getprotobyname", sock_getprotobyname, false);
            register_export_ok(vm, pkg, &["getprotobyname"]);
            register_native(vm, SymId::CORE, "getprotobyname", sock_getprotobyname, false);
            true
        }
        "IO::Socket::INET" => {
            register_native(vm, pkg, "new", io_inet_new, false);
            register_native(vm, pkg, "accept", io_inet_accept, false);
            register_native(vm, pkg, "sockport", io_inet_sockport, false);
            register_native(vm, pkg, "sockhost", io_inet_sockhost, false);
            register_native(vm, pkg, "peerport", io_inet_peerport, false);
            register_native(vm, pkg, "peerhost", io_inet_peerhost, false);
            register_native(vm, pkg, "autoflush", io_sock_autoflush, false);
            register_native(vm, pkg, "close", io_sock_close, false);
            register_native(vm, pkg, "shutdown", io_sock_shutdown, false);
            register_native(vm, pkg, "connected", io_inet_connected, false);
            register_native(vm, pkg, "fileno", io_sock_fileno, false);
            register_native(vm, pkg, "blocking", io_sock_blocking, false);
            true
        }
        "IO::Socket::UNIX" => {
            register_native(vm, pkg, "new", io_unix_new, false);
            register_native(vm, pkg, "accept", io_unix_accept, false);
            register_native(vm, pkg, "hostpath", io_unix_hostpath, false);
            register_native(vm, pkg, "peerpath", io_unix_peerpath, false);
            register_native(vm, pkg, "autoflush", io_sock_autoflush, false);
            register_native(vm, pkg, "close", io_sock_close, false);
            register_native(vm, pkg, "shutdown", io_sock_shutdown, false);
            register_native(vm, pkg, "fileno", io_sock_fileno, false);
            register_native(vm, pkg, "blocking", io_sock_blocking, false);
            true
        }
        "POSIX" => {
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            register_native(vm, pkg, "floor", posix_floor, true);
            register_native(vm, pkg, "ceil", posix_ceil, true);
            register_native(vm, pkg, "_exit", posix_exit, true);
            register_native(vm, pkg, "getcwd", cwd_getcwd, true);
            register_native(vm, pkg, "strftime", posix_strftime, true);
            register_native(vm, pkg, "WIFEXITED", posix_wifexited, true);
            register_native(vm, pkg, "WEXITSTATUS", posix_wexitstatus, true);
            register_native(vm, pkg, "WIFSIGNALED", posix_wifsignaled, true);
            register_native(vm, pkg, "WTERMSIG", posix_wtermsig, true);
            register_native(vm, pkg, "WIFSTOPPED", posix_wifstopped, true);
            register_native(vm, pkg, "WSTOPSIG", posix_wstopsig, true);
            register_const(vm, pkg, "WNOHANG", Value::from_i48_unchecked(crate::platform::WNOHANG as i64), true);
            register_const(vm, pkg, "WUNTRACED", Value::from_i48_unchecked(crate::platform::WUNTRACED as i64), true);
            let posix_consts = [
                ("O_RDONLY", crate::platform::O_RDONLY),
                ("O_WRONLY", crate::platform::O_WRONLY),
                ("O_RDWR", crate::platform::O_RDWR),
                ("O_CREAT", crate::platform::O_CREAT),
                ("O_EXCL", crate::platform::O_EXCL),
                ("O_TRUNC", crate::platform::O_TRUNC),
                ("O_APPEND", crate::platform::O_APPEND),
                ("O_NONBLOCK", crate::platform::O_NONBLOCK),
                ("F_DUPFD", crate::platform::F_DUPFD),
                ("F_GETFL", crate::platform::F_GETFL),
                ("F_SETFL", crate::platform::F_SETFL),
                ("SEEK_SET", crate::platform::SEEK_SET),
                ("SEEK_CUR", crate::platform::SEEK_CUR),
                ("SEEK_END", crate::platform::SEEK_END),
                ("SIGINT", crate::platform::sig_name_to_num("INT").unwrap_or(2)),
                ("SIGTERM", crate::platform::sig_name_to_num("TERM").unwrap_or(15)),
                ("SIGHUP", crate::platform::sig_name_to_num("HUP").unwrap_or(1)),
                ("SIGPIPE", crate::platform::sig_name_to_num("PIPE").unwrap_or(13)),
                ("SIGALRM", crate::platform::sig_name_to_num("ALRM").unwrap_or(14)),
                ("SIGCHLD", crate::platform::sig_name_to_num("CHLD").unwrap_or(20)),
                ("SIGUSR1", crate::platform::sig_name_to_num("USR1").unwrap_or(30)),
                ("SIGUSR2", crate::platform::sig_name_to_num("USR2").unwrap_or(31)),
                ("SIGKILL", crate::platform::sig_name_to_num("KILL").unwrap_or(9)),
                ("EPERM", 1),
                ("ENOENT", 2),
                ("EINTR", 4),
                ("EIO", 5),
                ("EBADF", 9),
                ("ECHILD", 10),
                ("ENOMEM", 12),
                ("EACCES", 13),
                ("EBUSY", 16),
                ("EEXIST", 17),
                ("ENOTDIR", 20),
                ("EISDIR", 21),
                ("EINVAL", 22),
                ("EMFILE", 24),
                ("ENOSPC", 28),
                ("EROFS", 30),
                ("EPIPE", 32),
                ("ERANGE", 34),
                ("EAGAIN", crate::platform::EAGAIN),
                ("EWOULDBLOCK", crate::platform::EWOULDBLOCK),
                ("ENOSYS", crate::platform::ENOSYS),
                ("LC_ALL", 0),
                ("LC_COLLATE", 1),
                ("LC_CTYPE", 2),
                ("LC_MONETARY", 3),
                ("LC_NUMERIC", 4),
                ("LC_TIME", 5),
            ];
            register_native(vm, pkg, "setlocale", posix_setlocale, true);
            for (cname, cval) in posix_consts {
                register_const(vm, pkg, cname, Value::from_i48_unchecked(cval as i64), true);
            }
            register_export_tag(
                vm,
                pkg,
                "sys_wait_h",
                &[
                    "WNOHANG",
                    "WUNTRACED",
                    "WIFEXITED",
                    "WEXITSTATUS",
                    "WIFSIGNALED",
                    "WTERMSIG",
                    "WIFSTOPPED",
                    "WSTOPSIG",
                ],
            );
            register_export_tag(
                vm,
                pkg,
                "signal_h",
                &[
                    "SIGINT", "SIGTERM", "SIGHUP", "SIGPIPE", "SIGALRM", "SIGCHLD", "SIGUSR1",
                    "SIGUSR2", "SIGKILL",
                ],
            );
            register_export_tag(
                vm,
                pkg,
                "errno_h",
                &[
                    "EPERM", "ENOENT", "EINTR", "EIO", "EBADF", "ECHILD", "ENOMEM", "EACCES",
                    "EBUSY", "EEXIST", "ENOTDIR", "EISDIR", "EINVAL", "EMFILE", "ENOSPC",
                    "EROFS", "EPIPE", "ERANGE", "EAGAIN", "EWOULDBLOCK", "ENOSYS",
                ],
            );
            register_export_tag(
                vm,
                pkg,
                "fcntl_h",
                &[
                    "O_RDONLY", "O_WRONLY", "O_RDWR", "O_CREAT", "O_EXCL", "O_TRUNC", "O_APPEND",
                    "O_NONBLOCK", "F_DUPFD", "F_GETFL", "F_SETFL", "SEEK_SET", "SEEK_CUR",
                    "SEEK_END",
                ],
            );
            register_export_tag(
                vm,
                pkg,
                "locale_h",
                &[
                    "setlocale", "LC_ALL", "LC_COLLATE", "LC_CTYPE", "LC_MONETARY", "LC_NUMERIC",
                    "LC_TIME",
                ],
            );
            true
        }
        "JSON" | "JSON::PP" | "JSON::XS" => {
            register_native(vm, pkg, "encode_json", json_encode, true);
            register_native(vm, pkg, "decode_json", json_decode, true);
            register_native(vm, pkg, "new", json_new, false);
            register_native(vm, pkg, "utf8", json_chain_self, false);
            register_native(vm, pkg, "canonical", json_chain_canonical, false);
            register_native(vm, pkg, "pretty", json_chain_pretty, false);
            register_native(vm, pkg, "encode", json_obj_encode, false);
            register_native(vm, pkg, "decode", json_obj_decode, false);
            true
        }
        "Carp" => {
            register_native(vm, pkg, "carp", carp_warn, true);
            register_native(vm, pkg, "cluck", carp_warn, true);
            register_native(vm, pkg, "croak", carp_die, true);
            register_native(vm, pkg, "confess", carp_die, true);
            true
        }
        "open" => {
            register_native_if_absent(vm, pkg, "import", pragma_open_import, false);
            register_native_if_absent(vm, pkg, "unimport", pragma_open_unimport, false);
            true
        }
        "Devel::Peek" => {
            register_native(vm, pkg, "Dump", devel_peek_dump, true);
            true
        }
        "File::Temp" => {
            register_native(vm, pkg, "tempdir", file_temp_tempdir, true);
            register_native(vm, pkg, "tempfile", file_temp_tempfile, true);
            true
        }
        "File::Basename" => {
            register_native(vm, pkg, "basename", fb_basename, true);
            register_native(vm, pkg, "dirname", fb_dirname, true);
            true
        }
        "File::Spec" => {
            register_native(vm, pkg, "catfile", fs_catfile, false);
            register_native(vm, pkg, "catdir", fs_catfile, false);
            register_native(vm, pkg, "curdir", fs_curdir, false);
            register_native(vm, pkg, "updir", fs_updir, false);
            register_native(vm, pkg, "rootdir", fs_rootdir, false);
            register_native(vm, pkg, "devnull", fs_devnull, false);
            register_native(vm, pkg, "file_name_is_absolute", fs_is_abs, false);
            register_native(vm, pkg, "splitpath", fs_splitpath, false);
            register_native(vm, pkg, "catpath", fs_catpath, false);
            register_native(vm, pkg, "splitdir", fs_splitdir, false);
            register_native(vm, pkg, "canonpath", fs_canonpath, false);
            register_native(vm, pkg, "rel2abs", fs_rel2abs, false);
            register_native(vm, pkg, "abs2rel", fs_abs2rel, false);
            register_native(vm, pkg, "tmpdir", fs_tmpdir, false);
            register_native(vm, pkg, "no_upwards", fs_no_upwards, false);
            register_native(vm, pkg, "case_tolerant", fs_case_tolerant, false);
            if vm.module_reg_err.is_none() {
                let ver_sym = vm.interner.intern("VERSION");
                let ver_val = vm.heap.alloc_str_slice("3.80");
                if let Err(e) = vm.set_global_scalar_checked(pkg, ver_sym, ver_val) {
                    vm.module_reg_err = Some(e);
                }
                vm.heap.release(ver_val);
            }
            true
        }
        "File::Spec::Functions" => {
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            register_native(vm, pkg, "catfile", fs_catfile, true);
            register_native(vm, pkg, "catdir", fs_catfile, true);
            register_native(vm, pkg, "curdir", fs_curdir, true);
            register_native(vm, pkg, "updir", fs_updir, true);
            register_native(vm, pkg, "rootdir", fs_rootdir, true);
            register_native(vm, pkg, "devnull", fs_devnull, true);
            register_native(vm, pkg, "file_name_is_absolute", fs_is_abs, true);
            register_native(vm, pkg, "splitpath", fs_splitpath, true);
            register_native(vm, pkg, "catpath", fs_catpath, true);
            register_native(vm, pkg, "splitdir", fs_splitdir, true);
            register_native(vm, pkg, "canonpath", fs_canonpath, true);
            register_native(vm, pkg, "rel2abs", fs_rel2abs, true);
            register_native(vm, pkg, "abs2rel", fs_abs2rel, true);
            register_native(vm, pkg, "tmpdir", fs_tmpdir, true);
            register_native(vm, pkg, "no_upwards", fs_no_upwards, true);
            register_native(vm, pkg, "case_tolerant", fs_case_tolerant, true);
            if vm.module_reg_err.is_none() {
                let ver_sym = vm.interner.intern("VERSION");
                let ver_val = vm.heap.alloc_str_slice("3.80");
                if let Err(e) = vm.set_global_scalar_checked(pkg, ver_sym, ver_val) {
                    vm.module_reg_err = Some(e);
                }
                vm.heap.release(ver_val);
            }
            register_export_tag(
                vm,
                pkg,
                "ALL",
                &[
                    "catfile", "catdir", "curdir", "updir", "rootdir", "devnull",
                    "file_name_is_absolute", "splitpath", "catpath", "splitdir",
                    "canonpath", "rel2abs", "abs2rel", "tmpdir", "no_upwards",
                    "case_tolerant",
                ],
            );
            true
        }
        "File::Path" => {
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            register_native(vm, pkg, "make_path", fp_make_path, false);
            register_native(vm, pkg, "remove_tree", fp_remove_tree, false);
            register_native(vm, pkg, "mkpath", fp_make_path, true);
            register_native(vm, pkg, "rmtree", fp_remove_tree, true);
            register_export_ok(vm, pkg, &["make_path", "remove_tree"]);
            true
        }
        "Cwd" => {
            register_native(vm, pkg, "getcwd", cwd_getcwd, true);
            register_native(vm, pkg, "cwd", cwd_getcwd, true);
            register_native(vm, pkg, "fastcwd", cwd_getcwd, true);
            register_native(vm, pkg, "fastgetcwd", cwd_getcwd, true);
            register_native(vm, pkg, "abs_path", cwd_abs_path, true);
            register_native(vm, pkg, "fast_abs_path", cwd_abs_path, true);
            register_native(vm, pkg, "realpath", cwd_abs_path, true);
            register_native(vm, pkg, "chdir", cwd_chdir, false);
            register_export_ok(vm, pkg, &["chdir", "fastcwd", "fast_abs_path"]);
            true
        }
        "Data::Dumper" => {
            register_native(vm, pkg, "Dumper", dd_dumper, true);
            run_embedded_module_source(vm, 
                r#"
                package Data::Dumper;
                sub new {
                    my ($c, $vals, $names) = @_;
                    bless { vals => $vals || [], names => $names || [], useqq => 0, terse => 0 }, ref($c) || $c;
                }
                sub Useqq { my $s = shift; $s->{useqq} = $_[0] if @_; $s }
                sub Terse { my $s = shift; $s->{terse} = $_[0] if @_; $s }
                sub Indent { my $s = shift; $s->{indent} = $_[0] if @_; $s }
                sub Sortkeys { my $s = shift; $s->{sortkeys} = $_[0] if @_; $s }
                sub Purity { my $s = shift; $s->{purity} = $_[0] if @_; $s }
                sub Quotekeys { my $s = shift; $s->{quotekeys} = $_[0] if @_; $s }
                sub Dump {
                    my $s = shift;
                    my $vals = $s->{vals} || [];
                    my $names = $s->{names} || [];
                    my $out = '';
                    for (my $i = 0; $i < @$vals; $i++) {
                        my $d = Data::Dumper::Dumper($vals->[$i]);
                        if (defined $names->[$i] && length $names->[$i]) {
                            $d =~ s/^\$VAR1 = /\$$names->[$i] = /;
                        }
                        $out .= $d;
                    }
                    $out;
                }
                1;
                "#,
                "<Data/Dumper.pm>",
                SymId::MAIN,
            );
            true
        }
        "File::Copy" => {
            run_embedded_module_source(vm, 
                r#"
                package File::Copy;
                our @EXPORT = qw(copy move);
                our @EXPORT_OK = qw(cp mv copy move);
                sub copy {
                    my ($src, $dst) = @_;
                    return 0 unless defined $src && defined $dst;
                    if (-d $dst) {
                        (my $base = $src) =~ s{^.*/}{};
                        $dst = "$dst/$base";
                    }
                    open my $in, '<:raw', $src or return 0;
                    open my $out, '>:raw', $dst or return 0;
                    my $buf;
                    while (my $n = read($in, $buf, 65536)) {
                        print $out $buf or return 0;
                    }
                    close $out or return 0;
                    close $in;
                    return 1;
                }
                sub move {
                    my ($src, $dst) = @_;
                    return 0 unless defined $src && defined $dst;
                    if (-d $dst) {
                        (my $base = $src) =~ s{^.*/}{};
                        $dst = "$dst/$base";
                    }
                    return 1 if rename($src, $dst);
                    return 0 unless copy($src, $dst);
                    unlink($src);
                    return 1;
                }
                sub cp { goto &copy }
                sub mv { goto &move }
                1;
                "#,
                "<File/Copy.pm>",
                SymId::MAIN,
            );
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            true
        }
        "deprecate" => {
            run_embedded_module_source(vm, 
                r#"
                package deprecate;
                use Config;
                our %Config;
                no warnings 'once';
                %Config = %Config::Config unless keys %Config;
                sub import {
                    my ($pkg, $mod_file, $mod_line) = caller(0);
                    my ($call_file, $call_line) = ($mod_file, $mod_line);
                    my $c = 1;
                    my $warn_depth = 1;
                    while (my @up = caller($c)) {
                        if ($up[0] ne 'if' && $up[0] ne 'deprecate') {
                            ($call_file, $call_line) = ($up[1], $up[2]);
                            $warn_depth = $c;
                            last;
                        }
                        $c++;
                    }
                    my $in_core = 0;
                    for my $k (qw(privlibexp archlibexp)) {
                        my $d = $deprecate::Config{$k};
                        next unless defined $d && length $d;
                        if (defined $mod_file && index($mod_file, $d) == 0) {
                            $in_core = 1;
                            last;
                        }
                    }
                    return unless $in_core;
                    return unless warnings::_enabled_at('deprecated', $warn_depth + 1);
                    my $msg = "$pkg will be removed from the Perl core distribution in the next major release. Please install the separate $pkg package. It is being used at $call_file, line $call_line.\n";
                    warn $msg;
                }
                1;
                "#,
                "<deprecate.pm>",
                SymId::MAIN,
            );
            true
        }
        "IPC::SysV" => {
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            for &(cname, cval) in crate::platform::sysv_ipc_consts() {
                register_const(vm, pkg, cname, Value::from_i48_unchecked(cval), true);
            }
            true
        }
        "Config" | "Config_heavy.pl" => {
            if let Err(e) = vm.check_stash_write_allowed(pkg, "Config") {
                vm.module_reg_err = Some(e);
                return true;
            }
            let cfg_sym = vm.interner.intern("Config");
            let hid = vm.get_global_hash(pkg, cfg_sym);
            if vm.is_named_capture_hash(hid) {
                vm.module_reg_err = Some(vm.err_at("Modification of a read-only value attempted"));
                return true;
            }
            let osname = crate::platform::perl_osname();
            let ptrsize_s = if crate::platform::perl_ptrsize() == 8 { "8" } else { "4" };
            let use64all_s = if crate::platform::perl_ptrsize() == 8 { "define" } else { "undef" };
            let byteorder_s = crate::platform::perl_byteorder();
            let path_sep_s = crate::platform::perl_path_sep();
            let exe_ext_s = crate::platform::perl_exe_ext();
            const CFG_KV: &str = "\
afsroot=\n\
osvers=20.0.0\n\
ccflags=\n\
useperlio=define\n\
useithreads=define\n\
use64bitint=define\n\
default_inc_excludes_dot=define\n\
d_quad=define\n\
d_double_style_ieee=define\n\
d_double_has_inf=define\n\
d_double_has_nan=define\n\
d_symlink=define\n\
d_readlink=define\n\
d_fork=define\n\
d_pipe=define\n\
d_waitpid=define\n\
d_getppid=define\n\
d_getpgrp=define\n\
d_setpgrp=define\n\
d_killpg=define\n\
d_alarm=define\n\
d_select=define\n\
d_fcntl=define\n\
d_flock=define\n\
d_socket=define\n\
d_getpbyname=define\n\
d_setlocale=define\n\
d_msg=define\n\
d_sem=define\n\
d_shm=define\n\
d_strtod=define\n\
nv_preserves_uv_bits=53\n\
d_truncate=define\n\
d_chown=define\n\
d_link=define\n\
d_umask=define\n\
d_times=define\n\
d_utime=define\n\
d_getgr=define\n\
d_getpw=define\n\
d_telldir=define\n\
d_seekdir=define\n\
d_fchdir=define\n\
d_crypt=define\n\
d_getcwd=define\n\
d_semctl_semid_ds=define\n\
i_pwd=define\n\
ivsize=8\n\
uvsize=8\n\
intsize=4\n\
shortsize=2\n\
doublesize=8\n\
d_longdbl=define\n\
longdblsize=8\n\
lseeksize=8\n\
nvsize=8\n\
PERL_VERSION=34\n\
PERL_SUBVERSION=1\n\
ivtype=long\n\
uvtype=unsigned long\n\
nvtype=double\n\
version=5.34.1\n\
extensions=B Fcntl IO File/Glob POSIX List/Util Scalar/Util Time/HiRes Cwd Digest/MD5 Digest/SHA MIME/Base64 Storable Encode Data/Dumper Socket IPC/SysV Devel/Peek Filter/Util/Call Unicode/Normalize threads threads/shared\n\
static_ext=\n\
sig_name=ZERO HUP INT QUIT ILL TRAP ABRT EMT FPE KILL BUS SEGV SYS PIPE ALRM TERM IOT\n\
sig_num=0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 6";
            let mut entries: Vec<(&str, &str)> = vec![
                ("osname", osname),
                ("archname", std::env::consts::ARCH),
                ("myuname", osname),
                ("path_sep", path_sep_s),
                ("exe_ext", exe_ext_s),
                ("_exe", exe_ext_s),
                ("use64bitall", use64all_s),
                ("longsize", ptrsize_s),
                ("ptrsize", ptrsize_s),
                ("sizesize", ptrsize_s),
                ("byteorder", byteorder_s),
            ];
            for line in CFG_KV.split('\n') {
                if let Some((k, v)) = line.split_once('=') {
                    entries.push((k, v));
                }
            }
            #[cfg(target_os = "macos")]
            entries.push(("usensgetexecutablepath", "define"));
            #[cfg(target_os = "linux")]
            entries.push(("d_procselfexe", "define"));
            for &(k, _) in &entries {
                if let Err(e) = vm.check_hash_write_allowed(hid, k) {
                    vm.module_reg_err = Some(e);
                    return true;
                }
            }
            for (k, v) in entries {
                let val = vm.heap.alloc_str_slice(v);
                if let Some(tie_obj) = vm.tied_hashes.get_live(hid, &vm.heap) {
                    let kv = vm.heap.alloc_str(k.to_owned());
                    let res = call_tied_inc_method(vm, tie_obj, "STORE", &[kv, val]);
                    vm.heap.release(kv);
                    vm.heap.release(val);
                    match res {
                        Ok(Some(rv)) => vm.heap.release(rv),
                        Ok(None) => {}
                        Err(e) => {
                            vm.module_reg_err = Some(e);
                            return true;
                        }
                    }
                } else if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                    if let Some(old) = m.insert(k.to_owned(), val) {
                        if old.is_heap() {
                            vm.heap.release(old);
                        }
                    }
                } else {
                    vm.heap.release(val);
                }
            }
            register_native_if_absent(vm, pkg, "import", config_import, false);
            register_native(vm, pkg, "non_bincompat_options", config_non_bincompat, false);
            true
        }
        "Test::More" => {
            register_native_if_absent(vm, pkg, "import", tm_import, false);
            register_native(vm, pkg, "plan", tm_plan, true);
            register_native(vm, pkg, "ok", tm_ok, true);
            register_native(vm, pkg, "is", tm_is, true);
            register_native(vm, pkg, "isnt", tm_isnt, true);
            register_native(vm, pkg, "like", tm_like, true);
            register_native(vm, pkg, "unlike", tm_unlike, true);
            register_native(vm, pkg, "cmp_ok", tm_cmp_ok, true);
            register_native(vm, pkg, "is_deeply", tm_is_deeply, true);
            register_native(vm, pkg, "done_testing", tm_done_testing, true);
            register_native(vm, pkg, "pass", tm_pass, true);
            register_native(vm, pkg, "fail", tm_fail, true);
            register_native(vm, pkg, "diag", tm_diag, true);
            register_native(vm, pkg, "skip", tm_skip, true);
            register_native(vm, pkg, "can_ok", tm_can_ok, true);
            register_native(vm, pkg, "isa_ok", tm_isa_ok, true);
            register_native(vm, pkg, "require_ok", tm_require_ok, true);
            register_native(vm, pkg, "use_ok", tm_use_ok, true);
            register_native(vm, pkg, "eq_array", tm_eq_array, true);
            register_native(vm, pkg, "eq_hash", tm_eq_hash, true);
            register_native(vm, pkg, "eq_set", tm_eq_set, true);
            true
        }
        "Unicode::UCD" => {
            register_native(vm, pkg, "UnicodeVersion", ucd_unicode_version, false);
            register_native(vm, pkg, "prop_invmap", ucd_prop_invmap, false);
            register_native(vm, pkg, "all_casefolds", ucd_all_casefolds, false);
            if vm.module_reg_err.is_none() {
                if let Err(e) = vm.check_stash_write_allowed(pkg, "MAX_CP") {
                    vm.module_reg_err = Some(e);
                } else {
                    let max_cp_sym = vm.interner.intern("MAX_CP");
                    let max_cp_val = Value::from_i64(i64::MAX, &mut vm.heap);
                    if let Err(e) = vm.set_global_scalar_checked(pkg, max_cp_sym, max_cp_val) {
                        vm.module_reg_err = Some(e);
                    }
                    vm.heap.release(max_cp_val);
                }
            }
            register_export_ok(vm, pkg, &["UnicodeVersion", "prop_invmap", "all_casefolds"]);
            true
        }
        "Unicode::Normalize" => {
            register_native(vm, pkg, "NFD", uni_norm_nfd, true);
            register_native(vm, pkg, "NFC", uni_norm_nfc, true);
            register_native(vm, pkg, "NFKD", uni_norm_nfkd, true);
            register_native(vm, pkg, "NFKC", uni_norm_nfkc, true);
            register_native(vm, pkg, "FCD", uni_norm_fcd, false);
            register_native(vm, pkg, "FCC", uni_norm_fcc, false);
            register_native(vm, pkg, "normalize", uni_norm_normalize, false);
            register_native(vm, pkg, "decompose", uni_norm_decompose, false);
            register_native(vm, pkg, "reorder", uni_norm_reorder, false);
            register_native(vm, pkg, "compose", uni_norm_compose, false);
            register_native(vm, pkg, "composeContiguous", uni_norm_compose_contiguous, false);
            register_native(vm, pkg, "getCombinClass", uni_norm_get_combin_class, false);
            register_native(vm, pkg, "checkNFD", uni_norm_check_nfd, false);
            register_native(vm, pkg, "checkNFC", uni_norm_check_nfc, false);
            register_native(vm, pkg, "checkNFKD", uni_norm_check_nfkd, false);
            register_native(vm, pkg, "checkNFKC", uni_norm_check_nfkc, false);
            register_native(vm, pkg, "checkFCD", uni_norm_check_fcd, false);
            register_native(vm, pkg, "checkFCC", uni_norm_check_fcc, false);
            register_native(vm, pkg, "check", uni_norm_check, false);
            register_native(vm, pkg, "getCanon", uni_norm_get_canon, false);
            register_native(vm, pkg, "getCompat", uni_norm_get_compat, false);
            register_native(vm, pkg, "getComposite", uni_norm_get_composite, false);
            register_native(vm, pkg, "isExclusion", uni_norm_is_exclusion, false);
            register_native(vm, pkg, "isSingleton", uni_norm_is_singleton, false);
            register_native(vm, pkg, "isNonStDecomp", uni_norm_is_non_st_decomp, false);
            register_native(vm, pkg, "isComp2nd", uni_norm_is_comp_2nd, false);
            if vm.module_reg_err.is_none() {
                let ver_sym = vm.interner.intern("VERSION");
                let ver_val = vm.heap.alloc_str_slice("1.28");
                if let Err(e) = vm.set_global_scalar_checked(pkg, ver_sym, ver_val) {
                    vm.module_reg_err = Some(e);
                }
                vm.heap.release(ver_val);
            }
            register_export_ok(
                vm,
                pkg,
                &[
                    "normalize",
                    "FCD",
                    "FCC",
                    "decompose",
                    "reorder",
                    "compose",
                    "composeContiguous",
                    "getCombinClass",
                    "check",
                    "checkNFD",
                    "checkNFC",
                    "checkNFKD",
                    "checkNFKC",
                    "checkFCD",
                    "checkFCC",
                    "getCanon",
                    "getCompat",
                    "getComposite",
                    "isExclusion",
                    "isSingleton",
                    "isNonStDecomp",
                    "isComp2nd",
                ],
            );
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            true
        }
        "Digest::MD5" => {
            register_native(vm, pkg, "_md5_raw", digest_md5_raw, false);
            register_native(vm, pkg, "md5", digest_md5_raw, false);
            register_native(vm, pkg, "md5_hex", digest_md5_hex, false);
            register_native(vm, pkg, "md5_base64", digest_md5_base64, false);
            register_export_ok(vm, pkg, &["md5", "md5_hex", "md5_base64"]);
            run_embedded_module_source(
                vm,
                r#"
                package Digest::MD5;
                require Exporter;
                our @ISA = ('Exporter');
                our @EXPORT_OK = qw(md5 md5_hex md5_base64);
                our $VERSION = '2.58';
                sub new {
                    my $class = shift;
                    bless { buf => '' }, ref($class) || $class;
                }
                sub reset { my $self = shift; $self->{buf} = ''; $self }
                sub clone { my $self = shift; bless { buf => $self->{buf} }, ref($self) }
                sub add {
                    my $self = shift;
                    for my $chunk (@_) {
                        $self->{buf} .= $chunk if defined $chunk;
                    }
                    $self;
                }
                sub addfile {
                    my ($self, $fh) = @_;
                    my $chunk;
                    while (read($fh, $chunk, 65536)) {
                        $self->{buf} .= $chunk;
                    }
                    $self;
                }
                sub digest {
                    my $self = shift;
                    my $d = _md5_raw($self->{buf});
                    $self->{buf} = '';
                    $d;
                }
                sub hexdigest {
                    my $self = shift;
                    my $d = md5_hex($self->{buf});
                    $self->{buf} = '';
                    $d;
                }
                sub b64digest {
                    my $self = shift;
                    my $d = md5_base64($self->{buf});
                    $self->{buf} = '';
                    $d;
                }
                1;
                "#,
                "Digest/MD5.pm",
                pkg,
            );
            true
        }
        "Storable" => {
            run_embedded_module_source(
                vm,
                r#"
                package Storable;
                require Exporter;
                our @ISA = ('Exporter');
                our @EXPORT_OK = qw(
                    dclone store nstore lock_store lock_nstore
                    retrieve lock_retrieve freeze nfreeze thaw
                );
                our $VERSION = '3.23';
                sub _dc {
                    my ($v, $seen) = @_;
                    return $v unless ref $v;
                    my $addr = "$v";
                    return $seen->{$addr} if exists $seen->{$addr};
                    require Scalar::Util;
                    my $rt = Scalar::Util::reftype($v);
                    my $cls = Scalar::Util::blessed($v);
                    my $out;
                    if ($rt eq 'ARRAY') {
                        $out = [];
                        $seen->{$addr} = $out;
                        @$out = map { _dc($_, $seen) } @$v;
                    } elsif ($rt eq 'HASH') {
                        $out = {};
                        $seen->{$addr} = $out;
                        for my $k (keys %$v) {
                            $out->{$k} = _dc($v->{$k}, $seen);
                        }
                    } elsif ($rt eq 'SCALAR' || $rt eq 'REF') {
                        my $sv = _dc($$v, $seen);
                        $out = \$sv;
                        $seen->{$addr} = $out;
                    } else {
                        return $v;
                    }
                    bless $out, $cls if defined $cls;
                    return $out;
                }
                sub dclone ($) { _dc($_[0], {}) }
                sub _enc_str {
                    my ($s) = @_;
                    return pack('N', length($s)) . $s;
                }
                sub _ser {
                    my ($v, $seen, $buf) = @_;
                    if (!defined $v) {
                        $$buf .= 'U';
                        return;
                    }
                    if (!ref $v) {
                        my $s = "$v";
                        $$buf .= 'S' . _enc_str($s);
                        return;
                    }
                    my $addr = "$v";
                    if (exists $seen->{$addr}) {
                        $$buf .= 'B' . pack('N', $seen->{$addr});
                        return;
                    }
                    require Scalar::Util;
                    my $id = $seen->{__next__}++;
                    $seen->{$addr} = $id;
                    my $rt = Scalar::Util::reftype($v);
                    my $cls = Scalar::Util::blessed($v);
                    if (defined $cls) {
                        $$buf .= 'O' . _enc_str($cls);
                    }
                    if ($rt eq 'ARRAY') {
                        $$buf .= 'A' . pack('N', scalar(@$v));
                        for my $el (@$v) {
                            _ser($el, $seen, $buf);
                        }
                    } elsif ($rt eq 'HASH') {
                        my @ks = keys %$v;
                        $$buf .= 'H' . pack('N', scalar(@ks));
                        for my $k (@ks) {
                            $$buf .= _enc_str($k);
                            _ser($v->{$k}, $seen, $buf);
                        }
                    } elsif ($rt eq 'SCALAR' || $rt eq 'REF') {
                        $$buf .= 'R';
                        _ser($$v, $seen, $buf);
                    } else {
                        $$buf .= 'U';
                    }
                }
                sub _dec_u32 {
                    my ($buf, $pos) = @_;
                    my $n = unpack('N', substr($$buf, $$pos, 4));
                    $$pos += 4;
                    return $n;
                }
                sub _dec_str {
                    my ($buf, $pos) = @_;
                    my $len = _dec_u32($buf, $pos);
                    my $s = substr($$buf, $$pos, $len);
                    $$pos += $len;
                    return $s;
                }
                sub _deser {
                    my ($buf, $pos, $objs) = @_;
                    my $tag = substr($$buf, $$pos, 1);
                    $$pos += 1;
                    return undef if $tag eq 'U';
                    return _dec_str($buf, $pos) if $tag eq 'S';
                    if ($tag eq 'B') {
                        my $id = _dec_u32($buf, $pos);
                        return $objs->[$id];
                    }
                    my $cls;
                    if ($tag eq 'O') {
                        $cls = _dec_str($buf, $pos);
                        $tag = substr($$buf, $$pos, 1);
                        $$pos += 1;
                    }
                    if ($tag eq 'A') {
                        my $arr = [];
                        push @$objs, $arr;
                        my $n = _dec_u32($buf, $pos);
                        for (my $i = 0; $i < $n; $i++) {
                            push @$arr, _deser($buf, $pos, $objs);
                        }
                        bless $arr, $cls if defined $cls;
                        return $arr;
                    }
                    if ($tag eq 'H') {
                        my $h = {};
                        push @$objs, $h;
                        my $n = _dec_u32($buf, $pos);
                        for (my $i = 0; $i < $n; $i++) {
                            my $k = _dec_str($buf, $pos);
                            $h->{$k} = _deser($buf, $pos, $objs);
                        }
                        bless $h, $cls if defined $cls;
                        return $h;
                    }
                    if ($tag eq 'R') {
                        my $slot;
                        my $r = \$slot;
                        push @$objs, $r;
                        $slot = _deser($buf, $pos, $objs);
                        bless $r, $cls if defined $cls;
                        return $r;
                    }
                    die "Storable: corrupt data (tag '$tag')\n";
                }
                sub freeze ($) {
                    my ($ref) = @_;
                    my $buf = 'PST0';
                    _ser($ref, { __next__ => 0 }, \$buf);
                    return $buf;
                }
                sub nfreeze ($) { freeze($_[0]) }
                sub thaw ($) {
                    my ($data) = @_;
                    return undef unless defined $data && substr($data, 0, 4) eq 'PST0';
                    my $pos = 4;
                    return _deser(\$data, \$pos, []);
                }
                sub store ($$) {
                    my ($ref, $file) = @_;
                    my $data = freeze($ref);
                    open my $fh, '>', $file or die "Can't create $file: $!\n";
                    binmode $fh;
                    print $fh $data;
                    close $fh or die "Can't close $file: $!\n";
                    return 1;
                }
                sub nstore ($$) { store($_[0], $_[1]) }
                sub lock_store ($$) { store($_[0], $_[1]) }
                sub lock_nstore ($$) { store($_[0], $_[1]) }
                sub retrieve ($) {
                    my ($file) = @_;
                    open my $fh, '<', $file or die "Can't open $file: $!\n";
                    binmode $fh;
                    local $/;
                    my $data = <$fh>;
                    close $fh;
                    return thaw($data);
                }
                sub lock_retrieve ($) { retrieve($_[0]) }
                1;
                "#,
                "<Storable.pm>",
                SymId::MAIN,
            );
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            true
        }
        "Encode" => {
            register_native_if_absent(vm, pkg, "import", exporter_import, false);
            register_native(vm, pkg, "decode", encode_decode, true);
            register_native(vm, pkg, "encode", encode_encode, true);
            register_native(vm, pkg, "decode_utf8", encode_decode_utf8, true);
            register_native(vm, pkg, "encode_utf8", encode_encode_utf8, true);
            register_native(vm, pkg, "is_utf8", encode_is_utf8, false);
            register_native(vm, pkg, "_utf8_on", encode_utf8_on, false);
            register_native(vm, pkg, "_utf8_off", encode_utf8_off, false);
            let encode_consts: [(&str, i64); 15] = [
                ("FB_DEFAULT", 0x0),
                ("FB_CROAK", 0x1),
                ("DIE_ON_ERR", 0x1),
                ("WARN_ON_ERR", 0x2),
                ("FB_QUIET", 0x4),
                ("RETURN_ON_ERR", 0x4),
                ("FB_WARN", 0x6),
                ("LEAVE_SRC", 0x8),
                ("PERLQQ", 0x100),
                ("FB_PERLQQ", 0x108),
                ("HTMLCREF", 0x200),
                ("FB_HTMLCREF", 0x208),
                ("XMLCREF", 0x400),
                ("FB_XMLCREF", 0x408),
                ("STOP_AT_PARTIAL", 0x800),
            ];
            for (cname, cval) in encode_consts {
                register_const(vm, pkg, cname, Value::from_i48_unchecked(cval), true);
            }
            register_export_ok(vm, pkg, &["is_utf8", "_utf8_on", "_utf8_off"]);
            register_export_tag(
                vm,
                pkg,
                "fallbacks",
                &[
                    "FB_DEFAULT", "FB_CROAK", "FB_QUIET", "FB_WARN", "FB_PERLQQ",
                    "FB_HTMLCREF", "FB_XMLCREF", "LEAVE_SRC",
                ],
            );
            true
        }
        _ => false,
    }
}

// =========================================================================
// Exporter
// =========================================================================

#[cold]
#[inline(never)]
fn md5_compute(data: &[u8]) -> [u8; 16] {
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cold]
#[inline(never)]
fn digest_md5_collect_bytes(vm: &mut Vm, args: &[Value]) -> VmResult<Vec<u8>> {
    let mut buf = Vec::new();
    for &v in args {
        let s = stdlib_val_to_string(vm, v)?;
        for ch in s.chars() {
            let cp = ch as u32;
            if cp > 0xFF {
                return Err(vm.err_at("Wide character in subroutine entry"));
            }
            buf.push(cp as u8);
        }
    }
    Ok(buf)
}

#[cold]
#[inline(never)]
fn digest_md5_raw(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let bytes = digest_md5_collect_bytes(vm, &args)?;
    let dig = md5_compute(&bytes);
    let s: String = dig.iter().map(|&b| b as char).collect();
    Ok(vm.heap.alloc_str(s))
}

#[cold]
#[inline(never)]
fn digest_md5_hex(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let bytes = digest_md5_collect_bytes(vm, &args)?;
    let dig = md5_compute(&bytes);
    let mut out = String::with_capacity(32);
    for b in dig {
        use std::fmt::Write;
        let _ = write!(out, "{:02x}", b);
    }
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn digest_md5_base64(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = digest_md5_collect_bytes(vm, &args)?;
    let dig = md5_compute(&bytes);
    let mut out = String::with_capacity(22);
    let mut i = 0;
    while i < dig.len() {
        let b0 = dig[i] as u32;
        let b1 = if i + 1 < dig.len() { dig[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < dig.len() { dig[i + 2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[((n >> 18) & 63) as usize] as char);
        out.push(B64[((n >> 12) & 63) as usize] as char);
        if i + 1 < dig.len() {
            out.push(B64[((n >> 6) & 63) as usize] as char);
        }
        if i + 2 < dig.len() {
            out.push(B64[(n & 63) as usize] as char);
        }
        i += 3;
    }
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn exporter_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() {
        return Ok(Value::ONE);
    }
    let from_name = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
    let from_pkg = vm.interner.intern(&from_name);
    let exp_pkg = vm.interner.intern("Exporter");
    let lvl_sym = vm.interner.intern("ExportLevel");
    let export_level = vm
        .get_global_scalar(exp_pkg, lvl_sym)
        .to_i64(&vm.heap)
        .max(0) as usize;
    let to_pkg = if export_level > 0 {
        let idx = vm.frames.len().saturating_sub(1 + export_level);
        vm.frames.get(idx).map(|f| f.package).unwrap_or_else(|| vm.current_package())
    } else {
        let cur_pkg = vm.current_package();
        if cur_pkg == from_pkg {
            vm.caller_package()
        } else {
            cur_pkg
        }
    };
    export_symbols(vm, from_pkg, to_pkg, &args[1..])?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn exporter_push_tags(vm: &mut Vm, args: &[Value], target_arr_name: &str) -> VmResult<Value> {
    let exp_pkg = vm.interner.intern("Exporter");
    let cur_pkg = vm.current_package();
    let pkg = if cur_pkg == exp_pkg {
        vm.caller_package()
    } else {
        cur_pkg
    };
    let tags_sym = vm.interner.intern("EXPORT_TAGS");
    let Some(tags_hid) = vm.get_global_hash_opt(pkg, tags_sym) else {
        return Ok(Value::ONE);
    };
    let tag_names: Vec<String> = if args.is_empty() {
        match vm.heap.get(tags_hid) {
            Some(HeapObj::Hash(h)) => h.keys_vec(),
            _ => Vec::new(),
        }
    } else {
        args.iter()
            .map(|&v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
            .collect()
    };
    let mut to_push: Vec<Value> = Vec::new();
    for tname in tag_names {
        let aref_opt = match vm.heap.get(tags_hid) {
            Some(HeapObj::Hash(h)) => h.get(&tname).copied(),
            _ => None,
        };
        if let Some(aref) = aref_opt {
            if let Some(aid) = aref.as_ref_target(&vm.heap).or_else(|| aref.as_heap()) {
                if let Some(HeapObj::Array(items)) = vm.heap.get(aid) {
                    to_push.extend(items.iter().copied());
                }
            }
        }
    }
    let dst_sym = vm.interner.intern(target_arr_name);
    let dst_aid = vm.get_global_array(pkg, dst_sym);
    for v in to_push {
        vm.heap.retain(v);
        if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(dst_aid) {
            arr.push(v);
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn exporter_export_ok_tags(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    exporter_push_tags(vm, &args, "EXPORT_OK")
}

#[cold]
#[inline(never)]
fn exporter_export_tags(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    exporter_push_tags(vm, &args, "EXPORT")
}

// =========================================================================
// Scalar::Util
// =========================================================================

fn su_blessed(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(t) = v.as_blessable_or_target(&vm.heap) else {
        return Ok(Value::UNDEF);
    };
    match vm.heap.blessed(t) {
        Some(pkg) => Ok(vm.heap.alloc_str(vm.interner.resolve(pkg).to_owned())),
        None => Ok(Value::UNDEF),
    }
}

fn su_reftype(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(t) = v.as_blessable_or_target(&vm.heap) else {
        return Ok(Value::UNDEF);
    };
    let rt = match vm.heap.reftype_str(t) {
        "Regexp" => "REGEXP",
        other => other,
    };
    Ok(vm.heap.alloc_str_slice(rt))
}

#[inline(never)]
fn su_refaddr(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(t) = v.as_blessable_or_target(&vm.heap) else {
        return Ok(Value::UNDEF);
    };
    Ok(Value::from_i48_unchecked(t.0 as i64 + 0x1000_0000))
}

#[inline(never)]
fn su_read_slot(vm: &Vm, v: Value) -> Value {
    let Some(id) = v.as_heap() else {
        return v;
    };
    match vm.heap.get(id) {
        Some(HeapObj::ScalarCell(inner)) => *inner,
        Some(HeapObj::LvalueElem { container, key, is_hash }) => {
            let container = *container;
            let key = *key;
            let is_hash = *is_hash;
            if is_hash {
                if key.is_small_str() {
                    return match vm.heap.get(container) {
                        Some(HeapObj::Hash(m)) => m.get_by_val(key, "").unwrap_or(Value::UNDEF),
                        _ => Value::UNDEF,
                    };
                }
                let ks = key.to_perl_string(&vm.heap, &vm.interner);
                match vm.heap.get(container) {
                    Some(HeapObj::Hash(m)) => m.get_str(&ks).unwrap_or(Value::UNDEF),
                    _ => Value::UNDEF,
                }
            } else {
                if matches!(vm.heap.get(container), Some(HeapObj::ScalarCell(_))) {
                    return vm.heap.cell_get(container);
                }
                let mut idx = key.to_i64(&vm.heap);
                match vm.heap.get(container) {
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
                }
            }
        }
        _ => v,
    }
}

#[inline(never)]
pub fn native_wants_lvalue(f: NativeFn) -> bool {
    let p = f as usize;
    p == (su_weaken as NativeFn) as usize
        || p == (su_isweak as NativeFn) as usize
        || p == (su_unweaken as NativeFn) as usize
        || p == (su_readonly as NativeFn) as usize
        || p == (encode_utf8_on as NativeFn) as usize
        || p == (encode_utf8_off as NativeFn) as usize
        || p == (utf8_upgrade as NativeFn) as usize
        || p == (utf8_downgrade as NativeFn) as usize
        || p == (utf8_encode as NativeFn) as usize
        || p == (utf8_decode as NativeFn) as usize
        || p == (bytes_substr as NativeFn) as usize
        || p == (ts_share as NativeFn) as usize
        || p == (ts_is_shared as NativeFn) as usize
        || p == (ts_lock as NativeFn) as usize
        || p == (ts_lock_acquire as NativeFn) as usize
        || p == (ts_lock_release as NativeFn) as usize
        || p == (ts_lock_count as NativeFn) as usize
        || p == (ts_cond_unlock as NativeFn) as usize
        || p == (ts_cond_relock as NativeFn) as usize
        || p == (ts_bless_native as NativeFn) as usize
        || p == (devel_peek_dump as NativeFn) as usize
}

pub fn native_skips_taint_propagation(f: NativeFn) -> bool {
    let p = f as usize;
    p == (su_tainted as NativeFn) as usize
        || p == (su_isweak as NativeFn) as usize
        || p == (su_readonly as NativeFn) as usize
        || p == (su_isdual as NativeFn) as usize
        || p == (su_looks_like_number as NativeFn) as usize
        || p == (su_blessed as NativeFn) as usize
        || p == (su_reftype as NativeFn) as usize
        || p == (su_refaddr as NativeFn) as usize
        || p == (su_isvstring as NativeFn) as usize
        || p == (su_openhandle as NativeFn) as usize
        || p == (utf8_true as NativeFn) as usize
        || p == (utf8_valid as NativeFn) as usize
        || p == (re_is_regexp as NativeFn) as usize
        || p == (ts_is_shared as NativeFn) as usize
}

pub fn native_reads_implicit_underscore(f: NativeFn) -> bool {
    let p = f as usize;
    p == (bytes_length as NativeFn) as usize
        || p == (bytes_ord as NativeFn) as usize
        || p == (bytes_chr as NativeFn) as usize
}

#[inline(never)]
fn su_weaken(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    if vm.is_lvalue_slot_readonly(v) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let mut is_mutable_cell = false;
    if let Some(vid) = v.as_heap() {
        match vm.heap.get(vid) {
            Some(HeapObj::ScalarCell(_)) => {
                is_mutable_cell = true;
            }
            Some(HeapObj::LvalueElem { container, key, is_hash }) => {
                let container = *container;
                let key = *key;
                let is_hash = *is_hash;
                if is_hash {
                    let ks = key.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    vm.check_hash_write_allowed(container, &ks)?;
                    is_mutable_cell = true;
                } else {
                    is_mutable_cell = true;
                }
            }
            _ => {}
        }
    }
    let cur = su_read_slot(vm, v);
    let Some(cid) = cur.as_heap() else {
        return Ok(Value::UNDEF);
    };
    let target_opt = match vm.heap.get(cid) {
        Some(HeapObj::Ref(t)) => Some(*t),
        Some(HeapObj::Closure { .. }) | Some(HeapObj::Regex(_)) => Some(cid),
        _ => None,
    };
    if let Some(target) = target_opt {
        if !is_mutable_cell
            && vm.destroy_depth > 0
            && vm.heap.slot(target).is_some_and(|s| s.header.destroying)
        {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        let weak_v = vm.heap.alloc_weak_ref(target);
        let wres = vm.write_lvalue_target(v, weak_v);
        vm.heap.release(weak_v);
        wres?;
    }
    Ok(Value::UNDEF)
}

#[inline(never)]
fn su_isweak(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::FALSE);
    };
    let cur = su_read_slot(vm, v);
    let is_w = cur
        .as_heap()
        .and_then(|id| match vm.heap.get(id) {
            Some(HeapObj::WeakRef(t, g)) => Some((*t, *g)),
            _ => None,
        })
        .map(|(t, g)| vm.heap.is_alive_gen(t, g))
        .unwrap_or(false);
    Ok(if is_w { Value::ONE } else { vm.heap.alloc_str(String::new()) })
}

#[inline(never)]
fn su_unweaken(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    if vm.is_lvalue_slot_readonly(v) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let cur = su_read_slot(vm, v);
    let target_opt = cur.as_heap().and_then(|id| match vm.heap.get(id) {
        Some(HeapObj::WeakRef(t, g)) if vm.heap.is_alive_gen(*t, *g) => Some(*t),
        _ => None,
    });
    if let Some(target) = target_opt {
        let strong_v = if matches!(
            vm.heap.get(target),
            Some(HeapObj::Closure { .. } | HeapObj::Regex(_))
        ) {
            vm.heap.retain_id(target);
            Value::from_heap(target)
        } else {
            vm.heap.alloc_ref(target)
        };
        let wres = vm.write_lvalue_target(v, strong_v);
        vm.heap.release(strong_v);
        wres?;
    }
    Ok(Value::UNDEF)
}

fn su_looks_like_number(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let ok = args
        .first()
        .map(|v| v.looks_like_number(&vm.heap))
        .unwrap_or(false);
    Ok(if ok { Value::ONE } else { vm.heap.alloc_str(String::new()) })
}

#[inline]
fn stdlib_val_to_string(vm: &mut Vm, v: Value) -> VmResult<String> {
    if !vm.overloads.is_empty() && vm.is_overloaded(v) {
        vm.overload_to_perl_string(v)
    } else {
        Ok(v.to_perl_string(&vm.heap, &vm.interner).into_owned())
    }
}

#[inline]
fn stdlib_val_to_f64(vm: &mut Vm, v: Value) -> VmResult<f64> {
    if !vm.overloads.is_empty() && vm.is_overloaded(v) {
        vm.overload_to_f64(v)
    } else {
        Ok(v.to_f64(&vm.heap))
    }
}

#[inline]
fn stdlib_val_to_i64(vm: &mut Vm, v: Value) -> VmResult<i64> {
    if !vm.overloads.is_empty() && vm.is_overloaded(v) {
        let f = vm.overload_to_f64(v)?;
        Ok(if !f.is_finite() { 0 } else { f.trunc() as i64 })
    } else {
        Ok(v.to_i64(&vm.heap))
    }
}

fn su_dualvar(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let num = if let Some(&v) = args.first() {
        stdlib_val_to_f64(vm, v)?
    } else {
        0.0
    };
    let iv = args.first().and_then(|v| {
        if !vm.overloads.is_empty() && vm.is_overloaded(*v) {
            None
        } else {
            v.as_exact_int(&vm.heap)
        }
    });
    let str_val = if let Some(&v) = args.get(1) {
        stdlib_val_to_string(vm, v)?
    } else {
        String::new()
    };
    let id = vm.heap.alloc(HeapObj::DualVar(Box::new(crate::gc::DualVarData { num, iv, str_val })));
    Ok(Value::from_heap(id))
}

#[cold]
#[inline(never)]
fn su_tainted(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if vm.taint_mode == 0 {
        return Ok(Value::ZERO);
    }
    let Some(&v) = args.first() else {
        return Ok(Value::ZERO);
    };
    if vm.is_tainted(v) {
        return Ok(Value::ONE);
    }
    let cur = vm.deref_lvalue_owned(v)?;
    let slot_v = su_read_slot(vm, cur);
    let is_t = vm.is_tainted(cur) || vm.is_tainted(slot_v);
    if cur.is_heap() {
        vm.heap.release(cur);
    }
    Ok(if is_t { Value::ONE } else { Value::ZERO })
}

#[cold]
#[inline(never)]
fn su_isdual(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let is_d = args
        .first()
        .and_then(|v| su_read_slot(vm, *v).as_heap())
        .is_some_and(|id| matches!(vm.heap.get(id), Some(HeapObj::DualVar(_))));
    Ok(if is_d {
        Value::ONE
    } else {
        vm.heap.alloc_str(String::new())
    })
}

#[cold]
#[inline(never)]
fn su_openhandle(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(id) = v.as_heap() else {
        return Ok(Value::UNDEF);
    };
    let target_id = match vm.heap.get(id) {
        Some(HeapObj::Ref(t)) => *t,
        _ => id,
    };
    let io_id_opt = match vm.heap.get(target_id) {
        Some(HeapObj::Io(_)) => Some(target_id),
        Some(HeapObj::Glob(g)) => g.io,
        _ => None,
    };
    let is_open = io_id_opt.is_some_and(|io_id| {
        matches!(
            vm.heap.get(io_id),
            Some(HeapObj::Io(io)) if !matches!(io.inner, crate::gc::IoInner::Closed)
        )
    });
    if is_open {
        vm.heap.retain(v);
        Ok(v)
    } else {
        Ok(Value::UNDEF)
    }
}

#[cold]
#[inline(never)]
fn su_readonly(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::ZERO);
    };
    let is_ro = vm.is_lvalue_slot_readonly(v)
        || v.as_heap().is_some_and(|id| shared_is_readonly(vm, id));
    Ok(if is_ro { Value::ONE } else { Value::ZERO })
}

#[cold]
#[inline(never)]
fn su_isvstring(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let is_vs = args
        .first()
        .and_then(|v| su_read_slot(vm, *v).as_heap())
        .is_some_and(|id| vm.heap.is_vstring(id));
    Ok(if is_vs {
        Value::ONE
    } else {
        vm.heap.alloc_str(String::new())
    })
}

// =========================================================================
// List::Util
// =========================================================================

fn lu_min(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((&first, rest)) = args.split_first() else { return Ok(Value::UNDEF); };
    let mut best = first;
    let mut best_n = stdlib_val_to_f64(vm, first)?;
    for &v in rest {
        let n = stdlib_val_to_f64(vm, v)?;
        if n < best_n { best = v; best_n = n; }
    }
    vm.heap.retain(best);
    Ok(best)
}

fn lu_max(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((&first, rest)) = args.split_first() else { return Ok(Value::UNDEF); };
    let mut best = first;
    let mut best_n = stdlib_val_to_f64(vm, first)?;
    for &v in rest {
        let n = stdlib_val_to_f64(vm, v)?;
        if n > best_n { best = v; best_n = n; }
    }
    vm.heap.retain(best);
    Ok(best)
}

fn lu_minstr(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((&first, rest)) = args.split_first() else { return Ok(Value::UNDEF); };
    let mut best = first;
    let mut best_s = stdlib_val_to_string(vm, first)?;
    for &v in rest {
        let s = stdlib_val_to_string(vm, v)?;
        if s < best_s { best = v; best_s = s; }
    }
    vm.heap.retain(best);
    Ok(best)
}

fn lu_maxstr(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((&first, rest)) = args.split_first() else { return Ok(Value::UNDEF); };
    let mut best = first;
    let mut best_s = stdlib_val_to_string(vm, first)?;
    for &v in rest {
        let s = stdlib_val_to_string(vm, v)?;
        if s > best_s { best = v; best_s = s; }
    }
    vm.heap.retain(best);
    Ok(best)
}

fn lu_sum(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() { return Ok(Value::UNDEF); }
    let mut s = 0.0;
    for v in args { s += stdlib_val_to_f64(vm, v)?; }
    Ok(vm.num_to_value(s))
}

fn lu_sum0(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut s = 0.0;
    for v in args { s += stdlib_val_to_f64(vm, v)?; }
    Ok(vm.num_to_value(s))
}

fn lu_first(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() { return Ok(Value::UNDEF); }
    let cb = args[0];
    let saved_u = vm.save_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE);
    let mut out = Ok(Value::UNDEF);
    for &item in &args[1..] {
        vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, item);
        match vm.call_value(cb, Vec::new(), Context::Scalar) {
            Ok(r) => {
                let truthy = r.is_truthy(&vm.heap);
                if r.is_heap() { vm.heap.release(r); }
                if truthy {
                    vm.heap.retain(item);
                    out = Ok(item);
                    break;
                }
            }
            Err(e) => {
                out = Err(e);
                break;
            }
        }
    }
    vm.restore_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE, saved_u);
    out
}

fn lu_any(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() { return Ok(Value::ZERO); }
    let cb = args[0];
    let saved_u = vm.save_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE);
    let mut out: VmResult<Option<Value>> = Ok(None);
    for &item in &args[1..] {
        vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, item);
        match vm.call_value(cb, Vec::new(), Context::Scalar) {
            Ok(r) => {
                let truthy = r.is_truthy(&vm.heap);
                if r.is_heap() { vm.heap.release(r); }
                if truthy {
                    out = Ok(Some(Value::ONE));
                    break;
                }
            }
            Err(e) => {
                out = Err(e);
                break;
            }
        }
    }
    vm.restore_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE, saved_u);
    match out? {
        Some(v) => Ok(v),
        None => Ok(vm.heap.alloc_str(String::new())),
    }
}

fn lu_all(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() { return Ok(Value::ONE); }
    let cb = args[0];
    let saved_u = vm.save_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE);
    let mut out: VmResult<bool> = Ok(true);
    for &item in &args[1..] {
        vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, item);
        match vm.call_value(cb, Vec::new(), Context::Scalar) {
            Ok(r) => {
                let truthy = r.is_truthy(&vm.heap);
                if r.is_heap() { vm.heap.release(r); }
                if !truthy {
                    out = Ok(false);
                    break;
                }
            }
            Err(e) => {
                out = Err(e);
                break;
            }
        }
    }
    vm.restore_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE, saved_u);
    if out? {
        Ok(Value::ONE)
    } else {
        Ok(vm.heap.alloc_str(String::new()))
    }
}

fn lu_none(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() { return Ok(Value::ONE); }
    let cb = args[0];
    let saved_u = vm.save_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE);
    let mut out: VmResult<bool> = Ok(true);
    for &item in &args[1..] {
        vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, item);
        match vm.call_value(cb, Vec::new(), Context::Scalar) {
            Ok(r) => {
                let truthy = r.is_truthy(&vm.heap);
                if r.is_heap() { vm.heap.release(r); }
                if truthy {
                    out = Ok(false);
                    break;
                }
            }
            Err(e) => {
                out = Err(e);
                break;
            }
        }
    }
    vm.restore_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE, saved_u);
    if out? {
        Ok(Value::ONE)
    } else {
        Ok(vm.heap.alloc_str(String::new()))
    }
}

fn lu_uniq(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for v in args {
        let s = stdlib_val_to_string(vm, v)?;
        if seen.insert(s) {
            vm.heap.retain(v);
            out.push(v);
        }
    }
    let n = out.len() as i64;
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.extend(out);
        vm.list_written = true;
    }
    Ok(Value::from_i48_unchecked(n))
}

fn lu_uniqnum(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for v in args {
        let bits = stdlib_val_to_f64(vm, v)?.to_bits();
        if seen.insert(bits) {
            vm.heap.retain(v);
            out.push(v);
        }
    }
    let n = out.len() as i64;
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.extend(out);
        vm.list_written = true;
    }
    Ok(Value::from_i48_unchecked(n))
}

fn lu_shuffle(vm: &mut Vm, mut args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    for i in (1..args.len()).rev() {
        let j = (vm.next_rand() * (i + 1) as f64) as usize % (i + 1);
        args.swap(i, j);
    }
    let n = args.len() as i64;
    if ctx == Context::List {
        vm.list_buf.clear();
        for v in args {
            vm.heap.retain(v);
            vm.list_buf.push(v);
        }
        vm.list_written = true;
    }
    Ok(Value::from_i48_unchecked(n))
}

fn lu_reduce(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let cb = args[0];
    let saved_a = vm.save_global_scalar_for_scope(SymId::MAIN, SymId::A);
    let saved_b = vm.save_global_scalar_for_scope(SymId::MAIN, SymId::B);
    let mut acc = args[1];
    vm.heap.retain(acc);
    let mut err_out: Option<String> = None;
    for &item in &args[2..] {
        vm.set_global_scalar(SymId::MAIN, SymId::A, acc);
        vm.set_global_scalar(SymId::MAIN, SymId::B, item);
        match vm.call_value(cb, Vec::new(), Context::Scalar) {
            Ok(nv) => {
                vm.heap.release(acc);
                acc = nv;
            }
            Err(e) => {
                err_out = Some(e);
                break;
            }
        }
    }
    vm.restore_global_scalar_for_scope(SymId::MAIN, SymId::A, saved_a);
    vm.restore_global_scalar_for_scope(SymId::MAIN, SymId::B, saved_b);
    if let Some(e) = err_out {
        vm.heap.release(acc);
        return Err(e);
    }
    Ok(acc)
}

// =========================================================================
// Time::HiRes & POSIX
// =========================================================================

fn hr_time(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let t = crate::platform::unix_time_secs_f64();
    Ok(Value::from_f64(t))
}

fn hr_gettimeofday(vm: &mut Vm, _args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let (secs, micros) = crate::platform::unix_time_secs_micros();
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.push(Value::from_i64(secs, &mut vm.heap));
        vm.list_buf.push(Value::from_i64(micros, &mut vm.heap));
        vm.list_written = true;
        Ok(Value::from_i48_unchecked(2))
    } else {
        Ok(Value::from_f64(secs as f64 + micros as f64 / 1_000_000.0))
    }
}

fn hr_tv_interval(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let to_sec = |vm: &Vm, v: Value| -> f64 {
        if let Some(id) = v.as_ref_target(&vm.heap) {
            if let Some(HeapObj::Array(a)) = vm.heap.get(id) {
                let s = a.first().map(|x| x.to_f64(&vm.heap)).unwrap_or(0.0);
                let us = a.get(1).map(|x| x.to_f64(&vm.heap)).unwrap_or(0.0);
                return s + us / 1_000_000.0;
            }
        }
        0.0
    };
    let t0 = args.first().map(|&v| to_sec(vm, v)).unwrap_or(0.0);
    let t1 = args.get(1).map(|&v| to_sec(vm, v)).unwrap_or_else(crate::platform::unix_time_secs_f64);
    Ok(Value::from_f64(t1 - t0))
}

fn hr_sleep(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let secs = args.first().map(|v| v.to_f64(&vm.heap)).unwrap_or(0.0);
    let slept = vm
        .sysops
        .sleep(secs)
        .map_err(|e| format!("Time::HiRes::sleep failed: {}\n", e))?;
    Ok(Value::from_f64(slept))
}

fn fcntl_s_imode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mode = if let Some(&v) = args.first() {
        stdlib_val_to_i64(vm, v)?
    } else {
        0
    };
    Ok(Value::from_i48_unchecked(mode & 0o7777))
}

fn fcntl_s_ifmt(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if let Some(&v) = args.first() {
        let mode = stdlib_val_to_i64(vm, v)?;
        Ok(Value::from_i48_unchecked(mode & 0o170000))
    } else {
        Ok(Value::from_i48_unchecked(0o170000))
    }
}

fn fcntl_getpipe_sz(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(target_os = "linux")]
    {
        let _ = vm;
        Ok(Value::from_i48_unchecked(1032))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(vm.err_at_cur("Your vendor has not defined Fcntl macro F_GETPIPE_SZ, used"))
    }
}

fn fcntl_setpipe_sz(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(target_os = "linux")]
    {
        let _ = vm;
        Ok(Value::from_i48_unchecked(1031))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(vm.err_at_cur("Your vendor has not defined Fcntl macro F_SETPIPE_SZ, used"))
    }
}

fn hr_usleep(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let us = if let Some(&v) = args.first() {
        stdlib_val_to_f64(vm, v)?
    } else {
        0.0
    };
    if us > 0.0 {
        vm.sysops
            .sleep(us / 1_000_000.0)
            .map_err(|e| format!("Time::HiRes::usleep failed: {}\n", e))?;
    }
    Ok(Value::from_f64(us))
}

fn posix_floor(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let n = if let Some(&v) = args.first() {
        stdlib_val_to_f64(vm, v)?.floor()
    } else {
        0.0
    };
    Ok(vm.num_to_value(n))
}

fn posix_ceil(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let n = if let Some(&v) = args.first() {
        stdlib_val_to_f64(vm, v)?.ceil()
    } else {
        0.0
    };
    Ok(vm.num_to_value(n))
}

fn file_glob_bsd_glob(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let pat_args = if let Some(&first) = args.first() {
        vec![first]
    } else {
        Vec::new()
    };
    crate::builtins::call_builtin(vm, crate::bytecode::BuiltinId::Glob, pat_args, None, ctx)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn posix_strftime(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let fmt = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let sec = args.get(1).map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    let min = args.get(2).map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    let hour = args.get(3).map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    let mday = args.get(4).map(|v| v.to_i64(&vm.heap)).unwrap_or(1);
    let mon0 = args.get(5).map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    let year1900 = args.get(6).map(|v| v.to_i64(&vm.heap)).unwrap_or(70);
    let full_year = year1900 + 1900;
    let mon1 = mon0.clamp(0, 11) + 1;
    let days = days_from_civil(full_year, mon1, mday.max(1));
    let calc_wday = (days + 4).rem_euclid(7);
    let wday = args
        .get(7)
        .filter(|v| !v.is_undef())
        .map(|v| v.to_i64(&vm.heap))
        .filter(|&w| (0..=6).contains(&w))
        .unwrap_or(calc_wday);
    let month_offsets: [i64; 12] = if is_leap_year(full_year) {
        [0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335]
    } else {
        [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    };
    let calc_yday = month_offsets[mon0.clamp(0, 11) as usize] + (mday.max(1) - 1);
    let yday = args
        .get(8)
        .filter(|v| !v.is_undef())
        .map(|v| v.to_i64(&vm.heap))
        .filter(|&yd| (0..=365).contains(&yd))
        .unwrap_or(calc_yday);

    const WDAY_SHORT: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const WDAY_LONG: [&str; 7] = [
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
        "Saturday",
    ];
    const MON_SHORT: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    const MON_LONG: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];

    let mut out = String::with_capacity(fmt.len() + 16);
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let mut spec = match chars.next() {
            Some(ch) => ch,
            None => {
                out.push('%');
                break;
            }
        };
        if (spec == 'E' || spec == 'O') && chars.peek().is_some() {
            spec = chars.next().unwrap();
        }
        let h12 = match hour.rem_euclid(12) {
            0 => 12,
            h => h,
        };
        let ampm_upper = if hour < 12 { "AM" } else { "PM" };
        let ampm_lower = if hour < 12 { "am" } else { "pm" };
        let wi = wday.clamp(0, 6) as usize;
        let mi = mon0.clamp(0, 11) as usize;
        match spec {
            '%' => out.push('%'),
            'a' => out.push_str(WDAY_SHORT[wi]),
            'A' => out.push_str(WDAY_LONG[wi]),
            'b' | 'h' => out.push_str(MON_SHORT[mi]),
            'B' => out.push_str(MON_LONG[mi]),
            'c' => {
                use std::fmt::Write;
                let _ = write!(
                    out,
                    "{} {} {:2} {:02}:{:02}:{:02} {:04}",
                    WDAY_SHORT[wi], MON_SHORT[mi], mday, hour, min, sec, full_year
                );
            }
            'C' => {
                use std::fmt::Write;
                let _ = write!(out, "{:02}", full_year.div_euclid(100));
            }
            'd' => {
                use std::fmt::Write;
                let _ = write!(out, "{:02}", mday);
            }
            'D' | 'x' => {
                use std::fmt::Write;
                let _ = write!(out, "{:02}/{:02}/{:02}", mon1, mday, full_year.rem_euclid(100));
            }
            'e' => {
                use std::fmt::Write;
                let _ = write!(out, "{:2}", mday);
            }
            'F' => {
                use std::fmt::Write;
                let _ = write!(out, "{:04}-{:02}-{:02}", full_year, mon1, mday);
            }
            'H' => {
                use std::fmt::Write;
                let _ = write!(out, "{:02}", hour);
            }
            'I' => {
                use std::fmt::Write;
                let _ = write!(out, "{:02}", h12);
            }
            'j' => {
                use std::fmt::Write;
                let _ = write!(out, "{:03}", yday + 1);
            }
            'k' => {
                use std::fmt::Write;
                let _ = write!(out, "{:2}", hour);
            }
            'l' => {
                use std::fmt::Write;
                let _ = write!(out, "{:2}", h12);
            }
            'm' => {
                use std::fmt::Write;
                let _ = write!(out, "{:02}", mon1);
            }
            'M' => {
                use std::fmt::Write;
                let _ = write!(out, "{:02}", min);
            }
            'n' => out.push('\n'),
            'p' => out.push_str(ampm_upper),
            'P' => out.push_str(ampm_lower),
            'r' => {
                use std::fmt::Write;
                let _ = write!(out, "{:02}:{:02}:{:02} {}", h12, min, sec, ampm_upper);
            }
            'R' => {
                use std::fmt::Write;
                let _ = write!(out, "{:02}:{:02}", hour, min);
            }
            's' => {
                use std::fmt::Write;
                let epoch = days * 86400 + hour * 3600 + min * 60 + sec;
                let _ = write!(out, "{}", epoch);
            }
            'S' => {
                use std::fmt::Write;
                let _ = write!(out, "{:02}", sec);
            }
            't' => out.push('\t'),
            'T' | 'X' => {
                use std::fmt::Write;
                let _ = write!(out, "{:02}:{:02}:{:02}", hour, min, sec);
            }
            'u' => {
                use std::fmt::Write;
                let _ = write!(out, "{}", if wday == 0 { 7 } else { wday });
            }
            'U' => {
                use std::fmt::Write;
                let wk = (yday + 7 - wday) / 7;
                let _ = write!(out, "{:02}", wk);
            }
            'w' => {
                use std::fmt::Write;
                let _ = write!(out, "{}", wday);
            }
            'W' => {
                use std::fmt::Write;
                let mon_wday = (wday + 6) % 7;
                let wk = (yday + 7 - mon_wday) / 7;
                let _ = write!(out, "{:02}", wk);
            }
            'y' => {
                use std::fmt::Write;
                let _ = write!(out, "{:02}", full_year.rem_euclid(100));
            }
            'Y' => {
                use std::fmt::Write;
                let _ = write!(out, "{:04}", full_year);
            }
            'z' => out.push_str("+0000"),
            'Z' => {
                let tz = vm.sysops.env_var("TZ").ok().flatten().unwrap_or_else(|| "UTC".to_owned());
                out.push_str(if tz.is_empty() { "UTC" } else { &tz });
            }
            other => {
                out.push('%');
                out.push(other);
            }
        }
    }
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn posix_exit(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let code = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
    vm.heap.flush_all_io();
    vm.sysops
        ._exit(code)
        .map_err(|e| format!("POSIX::_exit failed: {}\n", e))?;
    Ok(Value::UNDEF)
}

fn posix_setlocale(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cat = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    let loc = args.get(1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned());
    match loc {
        None => {
            let cur = if vm.posix_ctype_locale.is_empty() {
                "C".to_owned()
            } else {
                vm.posix_ctype_locale.clone()
            };
            Ok(vm.heap.alloc_str(cur))
        }
        Some(ref s)
            if s.is_empty()
                || s == "C"
                || s == "POSIX"
                || s.to_ascii_lowercase().contains("utf-8")
                || s.to_ascii_lowercase().contains("utf8") =>
        {
            let new_loc = if s.is_empty() { "C".to_owned() } else { s.clone() };
            if cat == 0 || cat == 2 {
                let lower = new_loc.to_ascii_lowercase();
                let is_utf8 = lower.contains("utf-8") || lower.contains("utf8");
                vm.posix_ctype_locale = new_loc.clone();
                vm.pos_map.locale_is_utf8 = is_utf8;
            }
            Ok(vm.heap.alloc_str(new_loc))
        }
        Some(_) => Ok(Value::UNDEF),
    }
}

// =========================================================================
// Native Zero-Intermediate-Alloc JSON Codec
// =========================================================================

fn json_new(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let pkg_name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_else(|| "JSON".to_owned());
    let pkg = vm.interner.intern(&pkg_name);
    let hid = vm.heap.alloc_hash_box();
    vm.heap.set_blessed(hid, Some(pkg));
    let r = vm.heap.alloc_ref(hid);
    vm.heap.release_id(hid);
    Ok(r)
}

fn json_chain_self(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    vm.heap.retain(v);
    Ok(v)
}

fn json_chain_canonical(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_v) = args.first() else { return Ok(Value::UNDEF); };
    let flag = args.get(1).map(|v| v.is_truthy(&vm.heap)).unwrap_or(true);
    if let Some(id) = self_v.as_ref_target(&vm.heap) {
        if matches!(vm.heap.get(id), Some(HeapObj::Hash(_))) {
            if vm.is_named_capture_hash(id) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            vm.check_hash_write_allowed(id, "canonical")?;
            if let Some(tie_obj) = vm.tied_hashes.get_live(id, &vm.heap) {
                let kv = vm.heap.alloc_str_val("canonical");
                let res = call_tied_inc_method(vm, tie_obj, "STORE", &[kv, Value::from_bool(flag)]);
                vm.heap.release(kv);
                if let Some(rv) = res? {
                    vm.heap.release(rv);
                }
            } else {
                let old = if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(id) {
                    m.insert("canonical".to_owned(), Value::from_bool(flag))
                } else {
                    None
                };
                if let Some(ov) = old {
                    vm.heap.release(ov);
                }
            }
        }
    }
    vm.heap.retain(self_v);
    Ok(self_v)
}

fn json_chain_pretty(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_v) = args.first() else { return Ok(Value::UNDEF); };
    let flag = args.get(1).map(|v| v.is_truthy(&vm.heap)).unwrap_or(true);
    if let Some(id) = self_v.as_ref_target(&vm.heap) {
        if matches!(vm.heap.get(id), Some(HeapObj::Hash(_))) {
            if vm.is_named_capture_hash(id) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            vm.check_hash_write_allowed(id, "pretty")?;
            if let Some(tie_obj) = vm.tied_hashes.get_live(id, &vm.heap) {
                let kv = vm.heap.alloc_str_val("pretty");
                let res = call_tied_inc_method(vm, tie_obj, "STORE", &[kv, Value::from_bool(flag)]);
                vm.heap.release(kv);
                if let Some(rv) = res? {
                    vm.heap.release(rv);
                }
            } else {
                let old = if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(id) {
                    m.insert("pretty".to_owned(), Value::from_bool(flag))
                } else {
                    None
                };
                if let Some(ov) = old {
                    vm.heap.release(ov);
                }
            }
        }
    }
    vm.heap.retain(self_v);
    Ok(self_v)
}

fn json_encode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let mut out = String::with_capacity(1024);
    let mut seen = HashSet::new();
    write_json(vm, v, &mut out, false, false, 0, &mut seen)?;
    Ok(vm.heap.alloc_str(out))
}

fn json_obj_encode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let self_v = args.first().copied().unwrap_or(Value::UNDEF);
    let val = args.get(1).copied().unwrap_or(Value::UNDEF);
    let (canonical, pretty) = if let Some(id) = self_v.as_ref_target(&vm.heap) {
        if matches!(vm.heap.get(id), Some(HeapObj::Hash(_))) {
            if let Some(tie_obj) = vm.tied_hashes.get_live(id, &vm.heap) {
                let ck = vm.heap.alloc_str_val("canonical");
                let cres = call_tied_inc_method(vm, tie_obj, "FETCH", &[ck]);
                vm.heap.release(ck);
                let c_flag = match cres? {
                    Some(v) => {
                        let b = v.is_truthy(&vm.heap);
                        vm.heap.release(v);
                        b
                    }
                    None => false,
                };
                let pk = vm.heap.alloc_str_val("pretty");
                let pres = if let Some(tie_obj2) = vm.tied_hashes.get_live(id, &vm.heap) {
                    call_tied_inc_method(vm, tie_obj2, "FETCH", &[pk])
                } else {
                    Ok(None)
                };
                vm.heap.release(pk);
                let p_flag = match pres? {
                    Some(v) => {
                        let b = v.is_truthy(&vm.heap);
                        vm.heap.release(v);
                        b
                    }
                    None => false,
                };
                (c_flag, p_flag)
            } else if let Some(HeapObj::Hash(m)) = vm.heap.get(id) {
                (
                    m.get("canonical").map(|v| v.is_truthy(&vm.heap)).unwrap_or(false),
                    m.get("pretty").map(|v| v.is_truthy(&vm.heap)).unwrap_or(false),
                )
            } else {
                (false, false)
            }
        } else {
            (false, false)
        }
    } else {
        (false, false)
    };
    let mut out = String::with_capacity(1024);
    let mut seen = HashSet::new();
    write_json(vm, val, &mut out, canonical, pretty, 0, &mut seen)?;
    if pretty {
        out.push('\n');
    }
    Ok(vm.heap.alloc_str(out))
}

#[inline]
fn push_i64_dec(n: i64, out: &mut String) {
    if n == 0 {
        out.push('0');
        return;
    }
    let neg = n < 0;
    let mut u: u64 = if neg { n.wrapping_neg() as u64 } else { n as u64 };
    let mut buf = [0u8; 20];
    let mut pos = 20;
    while u > 0 {
        pos -= 1;
        buf[pos] = b'0' + (u % 10) as u8;
        u /= 10;
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    out.push_str(std::str::from_utf8(&buf[pos..20]).unwrap_or(""));
}

#[inline]
fn stdlib_try_push_str(out: &mut String, s: &str, max_str_bytes: usize) -> VmResult<()> {
    let new_len = out
        .len()
        .checked_add(s.len())
        .ok_or_else(|| "Out of memory during string extend\n".to_owned())?;
    if new_len > max_str_bytes {
        return Err("Out of memory during string extend\n".to_owned());
    }
    if out.capacity() - out.len() < s.len() {
        out.try_reserve(s.len())
            .map_err(|_| "Out of memory during string extend\n".to_owned())?;
    }
    out.push_str(s);
    Ok(())
}

#[inline]
fn stdlib_try_push_char(out: &mut String, ch: char, max_str_bytes: usize) -> VmResult<()> {
    let clen = ch.len_utf8();
    let new_len = out
        .len()
        .checked_add(clen)
        .ok_or_else(|| "Out of memory during string extend\n".to_owned())?;
    if new_len > max_str_bytes {
        return Err("Out of memory during string extend\n".to_owned());
    }
    if out.capacity() - out.len() < clen {
        out.try_reserve(clen)
            .map_err(|_| "Out of memory during string extend\n".to_owned())?;
    }
    out.push(ch);
    Ok(())
}

fn write_json(
    vm: &mut Vm,
    v: Value,
    out: &mut String,
    canonical: bool,
    pretty: bool,
    depth: usize,
    seen: &mut HashSet<GcId>,
) -> VmResult<()> {
    vm.charge_mctx_steps(1)?;
    let max_depth = vm.budget.max_depth;
    let max_str_bytes = vm.budget.max_str_bytes;
    if depth > max_depth {
        return Err("JSON encoding exceeded maximum nesting depth\n".to_owned());
    }
    vm.check_str_budget(out.len())?;
    if v.is_undef() {
        stdlib_try_push_str(out, "null", max_str_bytes)?;
        return Ok(());
    }
    if let Some((b, l)) = v.as_small_str() {
        let s = String::from_utf8_lossy(&b[..l]);
        write_json_str(&s, out, max_str_bytes)?;
        return Ok(());
    }
    if let Some(i) = v.as_inline_int() {
        let before = out.len();
        push_i64_dec(i, out);
        if out.len() > max_str_bytes {
            out.truncate(before);
            return Err("Out of memory during string extend\n".to_owned());
        }
        return Ok(());
    }
    if let Some(f) = v.as_float() {
        stdlib_try_push_str(out, &crate::value::format_perl_float(f), max_str_bytes)?;
        return Ok(());
    }
    if let Some(id) = v.as_heap() {
        enum JsonHeapKind {
            BigInt(String),
            ScalarCell(Value),
            Str(String),
            Ref(GcId),
            Null,
        }
        let kind = match vm.heap.get(id) {
            Some(HeapObj::BigInt(i)) => JsonHeapKind::BigInt(i.get().to_string()),
            Some(HeapObj::ScalarCell(inner)) => JsonHeapKind::ScalarCell(*inner),
            Some(HeapObj::Str(s)) => JsonHeapKind::Str(s.clone()),
            Some(HeapObj::DualVar(dv)) => JsonHeapKind::Str(dv.str_val.clone()),
            Some(HeapObj::Ref(t)) => JsonHeapKind::Ref(*t),
            Some(HeapObj::WeakRef(t, g)) if vm.heap.is_alive_gen(*t, *g) => JsonHeapKind::Ref(*t),
            _ => JsonHeapKind::Null,
        };
        match kind {
            JsonHeapKind::BigInt(s) => stdlib_try_push_str(out, &s, max_str_bytes)?,
            JsonHeapKind::ScalarCell(inner) => {
                write_json(vm, inner, out, canonical, pretty, depth + 1, seen)?;
            }
            JsonHeapKind::Str(s) => write_json_str(&s, out, max_str_bytes)?,
            JsonHeapKind::Ref(t) => {
                if !seen.insert(t) {
                    return Err("Circular reference encountered in JSON encoding\n".to_owned());
                }
                let res = write_json_container(vm, t, out, canonical, pretty, depth, seen);
                seen.remove(&t);
                res?;
            }
            JsonHeapKind::Null => stdlib_try_push_str(out, "null", max_str_bytes)?,
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn write_json_container(
    vm: &mut Vm,
    id: crate::gc::GcId,
    out: &mut String,
    canonical: bool,
    pretty: bool,
    depth: usize,
    seen: &mut HashSet<GcId>,
) -> VmResult<()> {
    let max_str_bytes = vm.budget.max_str_bytes;
    enum JsonCont {
        Arr(Vec<Value>),
        Hash(Vec<(String, Value)>),
        Other,
    }
    if vm.is_named_capture_hash(id) && vm.named_hashes_dirty {
        vm.flush_named_capture_hashes()?;
    }
    if id == vm.capture_arr_id && vm.caret_capture_dirty {
        vm.sync_caret_capture_array_checked()?;
    }
    let cont = match vm.heap.get(id) {
        Some(HeapObj::Array(arr)) => JsonCont::Arr(arr.clone()),
        Some(HeapObj::Hash(map)) => JsonCont::Hash(map.entries_vec()),
        _ => JsonCont::Other,
    };
    match cont {
        JsonCont::Arr(arr) => {
            stdlib_try_push_char(out, '[', max_str_bytes)?;
            let nonempty = !arr.is_empty();
            for (i, item) in arr.into_iter().enumerate() {
                if i > 0 { stdlib_try_push_char(out, ',', max_str_bytes)?; }
                if pretty {
                    stdlib_try_push_char(out, '\n', max_str_bytes)?;
                    for _ in 0..depth + 1 { stdlib_try_push_str(out, "   ", max_str_bytes)?; }
                }
                write_json(vm, item, out, canonical, pretty, depth + 1, seen)?;
            }
            if pretty && nonempty {
                stdlib_try_push_char(out, '\n', max_str_bytes)?;
                for _ in 0..depth { stdlib_try_push_str(out, "   ", max_str_bytes)?; }
            }
            stdlib_try_push_char(out, ']', max_str_bytes)?;
        }
        JsonCont::Hash(mut entries) => {
            stdlib_try_push_char(out, '{', max_str_bytes)?;
            if canonical {
                entries.sort_by(|a, b| a.0.cmp(&b.0));
            }
            let nonempty = !entries.is_empty();
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 { stdlib_try_push_char(out, ',', max_str_bytes)?; }
                if pretty {
                    stdlib_try_push_char(out, '\n', max_str_bytes)?;
                    for _ in 0..depth + 1 { stdlib_try_push_str(out, "   ", max_str_bytes)?; }
                }
                write_json_str(&k, out, max_str_bytes)?;
                stdlib_try_push_char(out, ':', max_str_bytes)?;
                if pretty { stdlib_try_push_char(out, ' ', max_str_bytes)?; }
                write_json(vm, val, out, canonical, pretty, depth + 1, seen)?;
            }
            if pretty && nonempty {
                stdlib_try_push_char(out, '\n', max_str_bytes)?;
                for _ in 0..depth { stdlib_try_push_str(out, "   ", max_str_bytes)?; }
            }
            stdlib_try_push_char(out, '}', max_str_bytes)?;
        }
        JsonCont::Other => stdlib_try_push_str(out, "null", max_str_bytes)?,
    }
    Ok(())
}

#[inline]
fn write_json_str(s: &str, out: &mut String, max_str_bytes: usize) -> VmResult<()> {
    stdlib_try_push_char(out, '"', max_str_bytes)?;
    let bytes = s.as_bytes();
    let mut last = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b < 0x20 || b == b'"' || b == b'\\' {
            if i > last {
                stdlib_try_push_str(out, &s[last..i], max_str_bytes)?;
            }
            match b {
                b'"' => stdlib_try_push_str(out, "\\\"", max_str_bytes)?,
                b'\\' => stdlib_try_push_str(out, "\\\\", max_str_bytes)?,
                b'\n' => stdlib_try_push_str(out, "\\n", max_str_bytes)?,
                b'\r' => stdlib_try_push_str(out, "\\r", max_str_bytes)?,
                b'\t' => stdlib_try_push_str(out, "\\t", max_str_bytes)?,
                0x08 => stdlib_try_push_str(out, "\\b", max_str_bytes)?,
                0x0c => stdlib_try_push_str(out, "\\f", max_str_bytes)?,
                other => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    let esc = [b'\\', b'u', b'0', b'0', HEX[(other >> 4) as usize], HEX[(other & 0x0f) as usize]];
                    stdlib_try_push_str(out, std::str::from_utf8(&esc).unwrap_or(""), max_str_bytes)?;
                }
            }
            last = i + 1;
        }
    }
    if last < bytes.len() {
        stdlib_try_push_str(out, &s[last..], max_str_bytes)?;
    }
    stdlib_try_push_char(out, '"', max_str_bytes)?;
    Ok(())
}

fn json_decode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = if let Some(&v) = args.first() {
        stdlib_val_to_string(vm, v)?
    } else {
        String::new()
    };
    let mut p = JsonParser { bytes: s.as_bytes(), pos: 0, depth: 0 };
    p.parse_value(vm)
}

fn json_obj_decode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = if let Some(&v) = args.get(1) {
        stdlib_val_to_string(vm, v)?
    } else {
        String::new()
    };
    let mut p = JsonParser { bytes: s.as_bytes(), pos: 0, depth: 0 };
    p.parse_value(vm)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    #[cold]
    #[inline(never)]
    fn parse_value(&mut self, vm: &mut Vm) -> VmResult<Value> {
        vm.charge_mctx_steps(1)?;
        let max_depth = vm.budget.max_depth.min(128);
        if self.depth >= max_depth {
            return Err("JSON nesting depth exceeded".to_owned());
        }
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err("malformed JSON string".to_owned());
        }
        match self.bytes[self.pos] {
            b'"' => {
                let s = self.parse_string(vm)?;
                vm.check_str_budget(s.len())?;
                vm.check_heap_budget_add(s.len().saturating_add(64))?;
                Ok(vm.heap.alloc_str(s))
            }
            b'{' => {
                self.depth += 1;
                self.pos += 1;
                let mut map = HashMap::new();
                let mut map_bytes = 64usize;
                self.skip_ws();
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
                    self.pos += 1;
                } else {
                    loop {
                        self.skip_ws();
                        let k = match self.parse_string(vm) {
                            Ok(k) => k,
                            Err(e) => {
                                for (_, v) in map { vm.heap.release(v); }
                                self.depth -= 1;
                                return Err(e);
                            }
                        };
                        self.skip_ws();
                        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                            for (_, v) in map { vm.heap.release(v); }
                            self.depth -= 1;
                            return Err("expected ':' in JSON object".to_owned());
                        }
                        self.pos += 1;
                        let v = match self.parse_value(vm) {
                            Ok(v) => v,
                            Err(e) => {
                                for (_, mv) in map { vm.heap.release(mv); }
                                self.depth -= 1;
                                return Err(e);
                            }
                        };
                        let entry_bytes = k.len().saturating_add(128);
                        map_bytes = map_bytes.saturating_add(entry_bytes);
                        if let Err(e) = vm.check_arr_and_heap_budget(map.len() + 1, map_bytes) {
                            vm.heap.release(v);
                            for (_, mv) in map { vm.heap.release(mv); }
                            self.depth -= 1;
                            return Err(e);
                        }
                        if let Some(old) = map.insert(k, v) {
                            vm.heap.release(old);
                        }
                        self.skip_ws();
                        if self.pos < self.bytes.len() && self.bytes[self.pos] == b',' {
                            self.pos += 1;
                        } else if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
                            self.pos += 1;
                            break;
                        } else {
                            for (_, mv) in map { vm.heap.release(mv); }
                            self.depth -= 1;
                            return Err("expected ',' or '}' in JSON object".to_owned());
                        }
                    }
                }
                self.depth -= 1;
                if let Err(e) = vm.check_heap_budget_add(map_bytes.saturating_mul(2).saturating_add(128)) {
                    for (_, mv) in map { vm.heap.release(mv); }
                    return Err(e);
                }
                let hid = vm.heap.alloc_hash_from(PerlHash::from_fx_map(map));
                let r = vm.heap.alloc_ref(hid);
                vm.heap.release_id(hid);
                Ok(r)
            }
            b'[' => {
                self.depth += 1;
                self.pos += 1;
                let mut arr = Vec::new();
                self.skip_ws();
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                    self.pos += 1;
                } else {
                    loop {
                        let v = match self.parse_value(vm) {
                            Ok(v) => v,
                            Err(e) => {
                                for av in arr { vm.heap.release(av); }
                                self.depth -= 1;
                                return Err(e);
                            }
                        };
                        let new_len = arr.len() + 1;
                        if let Err(e) = vm.check_arr_and_heap_budget(
                            new_len,
                            new_len.saturating_mul(std::mem::size_of::<Value>()).saturating_add(64),
                        ) {
                            vm.heap.release(v);
                            for av in arr { vm.heap.release(av); }
                            self.depth -= 1;
                            return Err(e);
                        }
                        arr.push(v);
                        self.skip_ws();
                        if self.pos < self.bytes.len() && self.bytes[self.pos] == b',' {
                            self.pos += 1;
                        } else if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                            self.pos += 1;
                            break;
                        } else {
                            for av in arr { vm.heap.release(av); }
                            self.depth -= 1;
                            return Err("expected ',' or ']' in JSON array".to_owned());
                        }
                    }
                }
                self.depth -= 1;
                if let Err(e) = vm.check_heap_budget_add(
                    arr.len().saturating_mul(std::mem::size_of::<Value>()).saturating_add(128),
                ) {
                    for av in arr { vm.heap.release(av); }
                    return Err(e);
                }
                let aid = vm.heap.alloc(HeapObj::Array(arr));
                let r = vm.heap.alloc_ref(aid);
                vm.heap.release_id(aid);
                Ok(r)
            }
            b't' if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(Value::ONE)
            }
            b'f' if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(Value::ZERO)
            }
            b'n' if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(Value::UNDEF)
            }
            _ => {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && (self.bytes[self.pos].is_ascii_digit()
                        || matches!(self.bytes[self.pos], b'-' | b'+' | b'.' | b'e' | b'E'))
                {
                    self.pos += 1;
                }
                let ns = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid JSON number".to_owned())?;
                if !ns.contains('.') && !ns.contains('e') && !ns.contains('E') {
                    if let Ok(i) = ns.parse::<i64>() {
                        const I48_MIN: i64 = -(1i64 << 47);
                        const I48_MAX: i64 = (1i64 << 47) - 1;
                        if !(I48_MIN..=I48_MAX).contains(&i) {
                            vm.check_heap_budget_add(64)?;
                        }
                        return Ok(Value::from_i64(i, &mut vm.heap));
                    }
                }
                let f = ns.parse::<f64>().map_err(|_| format!("invalid JSON number: {}", ns))?;
                Ok(Value::from_f64(f))
            }
        }
    }

    fn parse_string(&mut self, vm: &mut Vm) -> VmResult<String> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err("expected '\"' in JSON".to_owned());
        }
        self.pos += 1;
        let max_str = vm.effective_str_budget();
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                vm.charge_mctx_steps(out.len() / 64)?;
                return Ok(out);
            }
            if out.len() >= max_str {
                return Err("Out of memory during string extend\n".to_owned());
            }
            if b == b'\\' && self.pos < self.bytes.len() {
                let e = self.bytes[self.pos];
                self.pos += 1;
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' if self.pos + 4 <= self.bytes.len() => {
                        let hs = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).unwrap_or("0");
                        self.pos += 4;
                        if let Ok(code) = u32::from_str_radix(hs, 16) {
                            if let Some(c) = char::from_u32(code) {
                                out.push(c);
                            }
                        }
                    }
                    other => out.push(other as char),
                }
            } else {
                out.push(b as char);
            }
        }
        Err("unterminated JSON string".to_owned())
    }
}

// =========================================================================
// Carp, File::*, Cwd, Data::Dumper
// =========================================================================

fn carp_warn(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut m = String::new();
    for a in args {
        m.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
    }
    let msg = vm.err_at_cur(&m);
    vm.write_stderr(msg.as_bytes())?;
    Ok(Value::ONE)
}

fn carp_die(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut m = String::new();
    for a in args {
        m.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
    }
    Err(vm.err_at_cur(&m))
}

fn fb_basename(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let p = if let Some(&v) = args.first() {
        stdlib_val_to_string(vm, v)?
    } else {
        String::new()
    };
    let base = Path::new(&p)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(vm.heap.alloc_str(base))
}

fn fb_dirname(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let p = if let Some(&v) = args.first() {
        stdlib_val_to_string(vm, v)?
    } else {
        String::new()
    };
    let dir = Path::new(&p)
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".".to_owned());
    Ok(vm.heap.alloc_str(dir))
}

fn fs_catfile(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut parts: Vec<String> = Vec::with_capacity(args.len());
    for (i, &a) in args.iter().enumerate() {
        let s = stdlib_val_to_string(vm, a)?;
        if i == 0 && (s == "File::Spec" || s == "File::Spec::Unix") {
            continue;
        }
        parts.push(s);
    }
    if parts.is_empty() {
        return Ok(vm.heap.alloc_str(String::new()));
    }
    #[cfg(windows)]
    let sep = '\\';
    #[cfg(not(windows))]
    let sep = '/';
    let joined = parts.join(&sep.to_string());
    // Collapse consecutive separators and strip trailing separator (preserving root "/"),
    // matching File::Spec::Unix->canonpath(join('/', @_)).
    let mut out = String::with_capacity(joined.len());
    let mut prev_sep = false;
    for ch in joined.chars() {
        if ch == sep {
            if !prev_sep {
                out.push(ch);
                prev_sep = true;
            }
        } else {
            out.push(ch);
            prev_sep = false;
        }
    }
    while out.len() > 1 && out.ends_with(sep) {
        out.pop();
    }
    Ok(vm.heap.alloc_str(out))
}

fn fs_curdir(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(vm.heap.alloc_str_slice("."))
}

fn fs_updir(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(vm.heap.alloc_str_slice(".."))
}

fn fs_devnull(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(windows)]
    let dn = "nul";
    #[cfg(not(windows))]
    let dn = "/dev/null";
    Ok(vm.heap.alloc_str_slice(dn))
}

fn fs_tmpdir(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut cand = String::new();
    if let Some(env_id) = vm.get_global_hash_opt(SymId::MAIN, SymId::ENV) {
        if let Some(HeapObj::Hash(m)) = vm.heap.get(env_id) {
            if let Some(v) = m.get_str("TMPDIR") {
                if v.is_defined(&vm.heap) {
                    let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    if !s.is_empty() && vm.sysops.is_dir(Path::new(&s)) {
                        cand = s;
                    }
                }
            }
        }
    }
    if cand.is_empty() {
        #[cfg(windows)]
        {
            cand = "C:\\Temp".to_owned();
        }
        #[cfg(not(windows))]
        {
            cand = "/tmp".to_owned();
        }
    }
    Ok(vm.heap.alloc_str(cand))
}

fn fs_no_upwards(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let start = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let mut kept = Vec::new();
    for &a in &args[start..] {
        let s = a.to_perl_string(&vm.heap, &vm.interner);
        if s != "." && s != ".." {
            vm.heap.retain(a);
            kept.push(a);
        }
    }
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.extend(kept);
        vm.list_written = true;
        Ok(Value::UNDEF)
    } else {
        let n = kept.len() as i64;
        for v in kept {
            vm.heap.release(v);
        }
        Ok(Value::from_i48_unchecked(n))
    }
}

fn fs_case_tolerant(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(any(target_os = "macos", windows))]
    {
        Ok(Value::ONE)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        Ok(Value::ZERO)
    }
}

fn fs_is_abs(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let s = if let Some(&v) = args.get(idx) {
        stdlib_val_to_string(vm, v)?
    } else {
        String::new()
    };
    Ok(if std::path::Path::new(&s).is_absolute() {
        Value::ONE
    } else {
        Value::ZERO
    })
}

fn fs_splitpath(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let s = if let Some(&v) = args.get(idx) {
        stdlib_val_to_string(vm, v)?
    } else {
        String::new()
    };
    let no_file = args.get(idx + 1).is_some_and(|v| v.is_truthy(&vm.heap));
    let (vol, rest) = if cfg!(windows)
        && s.len() >= 2
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.as_bytes()[1] == b':'
    {
        (s[..2].to_owned(), s[2..].to_owned())
    } else {
        (String::new(), s)
    };
    let (dir, file) = if no_file {
        (rest, String::new())
    } else if let Some(pos) = rest.rfind(|c| c == '/' || (cfg!(windows) && c == '\\')) {
        (rest[..=pos].to_owned(), rest[pos + 1..].to_owned())
    } else {
        (String::new(), rest)
    };
    let v0 = vm.heap.alloc_str(vol);
    let v1 = vm.heap.alloc_str(dir);
    let v2 = vm.heap.alloc_str(file);
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.push(v0);
        vm.list_buf.push(v1);
        vm.list_buf.push(v2);
        vm.list_written = true;
        Ok(Value::from_i48_unchecked(3))
    } else {
        vm.heap.release(v0);
        vm.heap.release(v1);
        Ok(v2)
    }
}

fn fs_catpath(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let vol = if let Some(&v) = args.get(idx) { stdlib_val_to_string(vm, v)? } else { String::new() };
    let dir = if let Some(&v) = args.get(idx + 1) { stdlib_val_to_string(vm, v)? } else { String::new() };
    let file = if let Some(&v) = args.get(idx + 2) { stdlib_val_to_string(vm, v)? } else { String::new() };
    let mut out = String::new();
    out.push_str(&vol);
    out.push_str(&dir);
    if !dir.is_empty()
        && !dir.ends_with('/')
        && !(cfg!(windows) && dir.ends_with('\\'))
        && !file.is_empty()
    {
        out.push(if cfg!(windows) { '\\' } else { '/' });
    }
    out.push_str(&file);
    Ok(vm.heap.alloc_str(out))
}

fn fs_rootdir(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(windows)]
    let rd = "\\";
    #[cfg(not(windows))]
    let rd = "/";
    Ok(vm.heap.alloc_str_slice(rd))
}

fn fs_splitdir(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let s = if let Some(&v) = args.get(idx) {
        stdlib_val_to_string(vm, v)?
    } else {
        String::new()
    };
    let parts: Vec<&str> = if s.is_empty() { Vec::new() } else { s.split('/').collect() };
    if ctx == Context::List {
        vm.list_buf.clear();
        for p in &parts {
            let sv = vm.heap.alloc_str((*p).to_owned());
            vm.list_buf.push(sv);
        }
        vm.list_written = true;
    }
    Ok(Value::from_i48_unchecked(parts.len() as i64))
}

fn fs_canonpath(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let s = if let Some(&v) = args.get(idx) {
        stdlib_val_to_string(vm, v)?
    } else {
        String::new()
    };
    if s.is_empty() {
        return Ok(vm.heap.alloc_str(String::new()));
    }
    let abs = s.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    let out = if abs {
        if parts.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    };
    Ok(vm.heap.alloc_str(out))
}

fn fs_rel2abs(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let path = if let Some(&v) = args.get(idx) {
        stdlib_val_to_string(vm, v)?
    } else {
        String::new()
    };
    if path.starts_with('/') {
        return Ok(vm.heap.alloc_str(path));
    }
    let mut used_cwd = false;
    let base = if let Some(&b) = args.get(idx + 1) {
        if b.is_undef() {
            used_cwd = true;
            vm.sysops
                .current_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| ".".to_owned())
        } else {
            stdlib_val_to_string(vm, b)?
        }
    } else {
        used_cwd = true;
        vm.sysops
            .current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| ".".to_owned())
    };
    let joined = if path.is_empty() || path == "." {
        base
    } else if base.ends_with('/') {
        format!("{}{}", base, path)
    } else {
        format!("{}/{}", base, path)
    };
    if used_cwd && vm.taint_mode != 0 {
        Ok(vm.alloc_tainted_str_always(joined))
    } else {
        Ok(vm.heap.alloc_str(joined))
    }
}

fn fs_abs2rel(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let path = if let Some(&v) = args.get(idx) {
        stdlib_val_to_string(vm, v)?
    } else {
        String::new()
    };
    let mut used_cwd = false;
    let base = if let Some(&b) = args.get(idx + 1) {
        if b.is_undef() {
            used_cwd = true;
            vm.sysops
                .current_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| ".".to_owned())
        } else {
            stdlib_val_to_string(vm, b)?
        }
    } else {
        used_cwd = true;
        vm.sysops
            .current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| ".".to_owned())
    };
    fn split_norm(s: &str) -> Vec<&str> {
        let mut parts: Vec<&str> = Vec::new();
        for seg in s.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if matches!(parts.last(), Some(&last) if last != "..") {
                    parts.pop();
                } else if !s.starts_with('/') {
                    parts.push("..");
                }
            } else {
                parts.push(seg);
            }
        }
        parts
    }
    let p_abs = if path.starts_with('/') {
        path.clone()
    } else {
        let cwd = vm
            .sysops
            .current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/".to_owned());
        format!("{}/{}", cwd.trim_end_matches('/'), path)
    };
    let b_abs = if base.starts_with('/') {
        base.clone()
    } else {
        let cwd = vm
            .sysops
            .current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "/".to_owned());
        format!("{}/{}", cwd.trim_end_matches('/'), base)
    };
    let p_parts = split_norm(&p_abs);
    let b_parts = split_norm(&b_abs);
    let common = p_parts
        .iter()
        .zip(b_parts.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let mut rel_parts: Vec<&str> = Vec::with_capacity(b_parts.len() - common + p_parts.len() - common);
    for _ in common..b_parts.len() {
        rel_parts.push("..");
    }
    rel_parts.extend_from_slice(&p_parts[common..]);
    let out = if rel_parts.is_empty() {
        ".".to_owned()
    } else {
        rel_parts.join("/")
    };
    if used_cwd && vm.taint_mode != 0 {
        Ok(vm.alloc_tainted_str_always(out))
    } else {
        Ok(vm.heap.alloc_str(out))
    }
}

fn config_non_bincompat(vm: &mut Vm, _args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_written = true;
        Ok(Value::ZERO)
    } else {
        Ok(Value::ZERO)
    }
}

fn fp_make_path(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut n = 0i64;
    for a in args {
        let p = vm.require_untainted_str(a, "dependency in mkdir")?;
        if vm.sysops.create_dir_all(Path::new(&p)).is_ok() {
            n += 1;
        }
    }
    Ok(Value::from_i48_unchecked(n))
}

fn fp_remove_tree(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut n = 0i64;
    for a in args {
        let p = vm.require_untainted_str(a, "dependency in rmdir")?;
        if vm.sysops.remove_dir_all(Path::new(&p)).is_ok() {
            n += 1;
        }
    }
    Ok(Value::from_i48_unchecked(n))
}

fn cwd_getcwd(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = vm
        .sysops
        .current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if vm.taint_mode != 0 {
        Ok(vm.alloc_tainted_str_always(s))
    } else {
        Ok(vm.heap.alloc_str(s))
    }
}

fn cwd_chdir(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let target = if let Some(&v) = args.first() {
        if v.is_defined(&vm.heap) {
            stdlib_val_to_string(vm, v)?
        } else {
            vm.sysops.env_var("HOME").ok().flatten().unwrap_or_default()
        }
    } else {
        vm.sysops.env_var("HOME").ok().flatten().unwrap_or_default()
    };
    if target.is_empty() {
        return Ok(Value::FALSE);
    }
    match vm.sysops.set_current_dir(std::path::Path::new(&target)) {
        Ok(()) => {
            if let Ok(cwd) = vm.sysops.current_dir() {
                let cwd_s = cwd.to_string_lossy().into_owned();
                let env_hid = vm.env_hash_id;
                if env_hid != GcId(u32::MAX) {
                    let val = vm.heap.alloc_str(cwd_s);
                    if let Some(HeapObj::Hash(h)) = vm.heap.get_mut(env_hid) {
                        if let Some(old) = h.insert("PWD".to_owned(), val) {
                            vm.heap.release(old);
                        }
                    } else {
                        vm.heap.release(val);
                    }
                }
            }
            Ok(Value::ONE)
        }
        Err(_) => Ok(Value::FALSE),
    }
}

fn cwd_abs_path(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let p = if let Some(&v) = args.first() {
        stdlib_val_to_string(vm, v)?
    } else {
        ".".to_owned()
    };
    match vm.sysops.canonicalize(Path::new(&p)) {
        Ok(c) => {
            let s = c.to_string_lossy().into_owned();
            if vm.taint_mode != 0 {
                Ok(vm.alloc_tainted_str_always(s))
            } else {
                Ok(vm.heap.alloc_str(s))
            }
        }
        Err(_) => Ok(Value::UNDEF),
    }
}

fn dd_dumper(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let max_str_bytes = vm.budget.max_str_bytes;
    let mut out = String::new();
    for (i, &v) in args.iter().enumerate() {
        stdlib_try_push_str(&mut out, &format!("$VAR{} = ", i + 1), max_str_bytes)?;
        let mut seen = HashSet::new();
        format_dump(vm, v, &mut out, 0, &mut seen)?;
        stdlib_try_push_str(&mut out, ";\n", max_str_bytes)?;
    }
    Ok(vm.heap.alloc_str(out))
}

#[inline]
fn format_dump_quoted_str(s: &str, out: &mut String, max_str_bytes: usize) -> VmResult<()> {
    stdlib_try_push_char(out, '\'', max_str_bytes)?;
    let mut last = 0usize;
    for (i, b) in s.bytes().enumerate() {
        if b == b'\\' || b == b'\'' {
            if i > last {
                stdlib_try_push_str(out, &s[last..i], max_str_bytes)?;
            }
            stdlib_try_push_str(out, if b == b'\\' { "\\\\" } else { "\\'" }, max_str_bytes)?;
            last = i + 1;
        }
    }
    if last < s.len() {
        stdlib_try_push_str(out, &s[last..], max_str_bytes)?;
    }
    stdlib_try_push_char(out, '\'', max_str_bytes)
}

#[cold]
#[inline(never)]
fn format_dump(vm: &mut Vm, v: Value, out: &mut String, indent: usize, seen: &mut HashSet<GcId>) -> VmResult<()> {
    vm.charge_mctx_steps(1)?;
    let max_depth = vm.budget.max_depth;
    let max_str_bytes = vm.budget.max_str_bytes;
    if indent > max_depth {
        return stdlib_try_push_str(out, "'...'", max_str_bytes);
    }
    vm.check_str_budget(out.len())?;
    if v.is_undef() {
        return stdlib_try_push_str(out, "undef", max_str_bytes);
    }
    if let Some((b, l)) = v.as_small_str() {
        let s = String::from_utf8_lossy(&b[..l]);
        return format_dump_quoted_str(&s, out, max_str_bytes);
    }
    if let Some(i) = v.as_inline_int() {
        return stdlib_try_push_str(out, &i.to_string(), max_str_bytes);
    }
    if let Some(f) = v.as_float() {
        return stdlib_try_push_str(out, &crate::value::format_perl_float(f), max_str_bytes);
    }
    if let Some(id) = v.as_heap() {
        enum DumpKind {
            Str(String),
            BigInt(String),
            ScalarCell(Value),
            Ref(GcId),
            Fallback,
        }
        let dk = match vm.heap.get(id) {
            Some(HeapObj::Str(s)) => DumpKind::Str(s.clone()),
            Some(HeapObj::BigInt(i)) => DumpKind::BigInt(i.get().to_string()),
            Some(HeapObj::ScalarCell(inner)) => DumpKind::ScalarCell(*inner),
            Some(HeapObj::Ref(t)) => DumpKind::Ref(*t),
            _ => DumpKind::Fallback,
        };
        match dk {
            DumpKind::Str(s) => format_dump_quoted_str(&s, out, max_str_bytes)?,
            DumpKind::BigInt(s) => stdlib_try_push_str(out, &s, max_str_bytes)?,
            DumpKind::ScalarCell(inner) => format_dump(vm, inner, out, indent + 1, seen)?,
            DumpKind::Ref(t) => {
                if !seen.insert(t) {
                    return stdlib_try_push_str(out, "$VAR_CYCLE", max_str_bytes);
                }
                let pad = "  ".repeat(indent + 1);
                let end_pad = "  ".repeat(indent);
                enum DumpTarget {
                    Arr(Vec<Value>),
                    Hash(Vec<(String, Value)>),
                    Other,
                }
                if vm.is_named_capture_hash(t) && vm.named_hashes_dirty {
                    vm.flush_named_capture_hashes()?;
                }
                if t == vm.capture_arr_id && vm.caret_capture_dirty {
                    vm.sync_caret_capture_array_checked()?;
                }
                let dt = match vm.heap.get(t) {
                    Some(HeapObj::Array(a)) => DumpTarget::Arr(a.clone()),
                    Some(HeapObj::Hash(m)) => {
                        let mut entries = m.entries_vec();
                        entries.sort_by(|a, b| a.0.cmp(&b.0));
                        DumpTarget::Hash(entries)
                    }
                    _ => DumpTarget::Other,
                };
                let res = match dt {
                    DumpTarget::Arr(a) => (|| -> VmResult<()> {
                        stdlib_try_push_str(out, "[\n", max_str_bytes)?;
                        for item in a {
                            stdlib_try_push_str(out, &pad, max_str_bytes)?;
                            format_dump(vm, item, out, indent + 1, seen)?;
                            stdlib_try_push_str(out, ",\n", max_str_bytes)?;
                        }
                        stdlib_try_push_str(out, &end_pad, max_str_bytes)?;
                        stdlib_try_push_char(out, ']', max_str_bytes)
                    })(),
                    DumpTarget::Hash(entries) => (|| -> VmResult<()> {
                        stdlib_try_push_str(out, "{\n", max_str_bytes)?;
                        for (k, val) in entries {
                            stdlib_try_push_str(out, &pad, max_str_bytes)?;
                            stdlib_try_push_char(out, '\'', max_str_bytes)?;
                            stdlib_try_push_str(out, &k, max_str_bytes)?;
                            stdlib_try_push_str(out, "' => ", max_str_bytes)?;
                            format_dump(vm, val, out, indent + 1, seen)?;
                            stdlib_try_push_str(out, ",\n", max_str_bytes)?;
                        }
                        stdlib_try_push_str(out, &end_pad, max_str_bytes)?;
                        stdlib_try_push_char(out, '}', max_str_bytes)
                    })(),
                    DumpTarget::Other => {
                        stdlib_try_push_str(out, &v.to_perl_string(&vm.heap, &vm.interner), max_str_bytes)
                    }
                };
                seen.remove(&t);
                res?;
            }
            DumpKind::Fallback => {
                stdlib_try_push_str(out, &v.to_perl_string(&vm.heap, &vm.interner), max_str_bytes)?;
            }
        }
    }
    Ok(())
}

// =========================================================================
// Test::More (classic TAP output!)
// =========================================================================

#[inline(never)]
fn utf8_read_slot_val_maybe_tied(vm: &mut Vm, v: Value) -> VmResult<(Value, bool)> {
    if let Some(id) = v.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::ScalarCell(_)) => {
                let rv = vm.read_cell_maybe_tied(id)?;
                return Ok((rv, true));
            }
            Some(HeapObj::LvalueElem { container, key, is_hash }) => {
                let (container, key, is_hash) = (*container, *key, *is_hash);
                if !is_hash {
                    if matches!(vm.heap.get(container), Some(HeapObj::ScalarCell(_))) {
                        let rv = vm.read_cell_maybe_tied(container)?;
                        return Ok((rv, true));
                    }
                }
                if is_hash {
                    if let Some(tie_obj) = vm.tied_hashes.get_live(container, &vm.heap) {
                        vm.heap.retain(tie_obj);
                        let res = call_tied_inc_method(vm, tie_obj, "FETCH", &[key]);
                        vm.heap.release(tie_obj);
                        return Ok((res?.unwrap_or(Value::UNDEF), true));
                    }
                } else if let Some(tie_obj) = vm.tied_arrays.get_live(container, &vm.heap) {
                    vm.heap.retain(tie_obj);
                    let res = call_tied_inc_method(vm, tie_obj, "FETCH", &[key]);
                    vm.heap.release(tie_obj);
                    return Ok((res?.unwrap_or(Value::UNDEF), true));
                }
                let rv = su_read_slot(vm, v);
                if let Some(cid) = rv.as_heap() {
                    if matches!(vm.heap.get(cid), Some(HeapObj::ScalarCell(_))) {
                        let tv = vm.read_cell_maybe_tied(cid)?;
                        return Ok((tv, true));
                    }
                }
                return Ok((rv, false));
            }
            _ => {}
        }
    }
    Ok((v, false))
}

#[inline(never)]
fn utf8_read_cell_str_tainted(vm: &mut Vm, v: Value) -> VmResult<(String, bool)> {
    let mut tainted = vm.taint_mode != 0 && vm.is_tainted(v);
    let (rv, owned) = utf8_read_slot_val_maybe_tied(vm, v)?;
    if vm.taint_mode != 0 && vm.is_tainted(rv) {
        tainted = true;
    }
    let s_res = if !vm.overloads.is_empty() && vm.is_overloaded(rv) {
        vm.overload_to_perl_string_tainted_cold(rv)
    } else {
        Ok((rv.to_perl_string(&vm.heap, &vm.interner).into_owned(), false))
    };
    if owned {
        vm.heap.release(rv);
    }
    let (s, ov_tainted) = s_res?;
    tainted |= ov_tainted;
    if tainted && vm.taint_mode != 0 {
        vm.overload_taint_seen = true;
    }
    Ok((s, tainted))
}

#[inline]
fn utf8_alloc_maybe_tainted_str(vm: &mut Vm, s: String, tainted: bool) -> Value {
    if tainted && vm.taint_mode != 0 {
        let sid = vm.heap.alloc(HeapObj::Str(s));
        let nv = Value::from_heap(sid);
        vm.mark_tainted(nv);
        nv
    } else {
        vm.heap.alloc_str(s)
    }
}

fn utf8_cell_target(vm: &Vm, v: Value) -> Option<GcId> {
    let id = v.as_heap()?;
    match vm.heap.get(id) {
        Some(HeapObj::ScalarCell(_)) => Some(id),
        Some(HeapObj::LvalueElem { container, is_hash: false, .. })
            if matches!(vm.heap.get(*container), Some(HeapObj::ScalarCell(_))) =>
        {
            Some(*container)
        }
        _ => None,
    }
}

#[inline(never)]
fn utf8_write_back(vm: &mut Vm, target_v: Value, nv: Value) -> VmResult<()> {
    if let Some(id) = target_v.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::ScalarCell(_)) => {
                vm.write_cell_maybe_tied(id, nv)?;
            }
            Some(HeapObj::LvalueElem { container, is_hash: false, .. })
                if matches!(vm.heap.get(*container), Some(HeapObj::ScalarCell(_))) =>
            {
                let cid = *container;
                vm.write_cell_maybe_tied(cid, nv)?;
            }
            Some(HeapObj::LvalueElem { container, key, is_hash }) => {
                let (container, key, is_hash) = (*container, *key, *is_hash);
                if is_hash {
                    let ks = key.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    vm.check_hash_write_allowed(container, &ks)?;
                    if let Some(tie_obj) = vm.tied_hashes.get_live(container, &vm.heap) {
                        vm.heap.retain(tie_obj);
                        let res = call_tied_inc_method(vm, tie_obj, "STORE", &[key, nv]);
                        vm.heap.release(tie_obj);
                        if let Some(rv) = res? {
                            vm.heap.release(rv);
                        }
                        return Ok(());
                    }
                } else {
                    if vm.is_readonly(container)
                        || vm.is_readonly_match_array(container)
                        || shared_is_readonly(vm, container)
                    {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    if let Some(tie_obj) = vm.tied_arrays.get_live(container, &vm.heap) {
                        vm.heap.retain(tie_obj);
                        let res = call_tied_inc_method(vm, tie_obj, "STORE", &[key, nv]);
                        vm.heap.release(tie_obj);
                        if let Some(rv) = res? {
                            vm.heap.release(rv);
                        }
                        return Ok(());
                    }
                }
                vm.write_lvalue_target(target_v, nv)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn utf8_identity(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    if let Some(id) = v.as_heap() {
        if matches!(vm.heap.get(id), Some(HeapObj::ScalarCell(_))) {
            return vm.read_cell_maybe_tied(id);
        }
        vm.heap.retain(v);
    }
    Ok(v)
}

#[inline(never)]
fn utf8_upgrade(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let (s, was_tainted) = utf8_read_cell_str_tainted(vm, v)?;
    let byte_len = s.len() as i64;
    if v.as_heap().is_some() {
        let sid = vm.heap.alloc(HeapObj::Str(s));
        if let Some(slot) = vm.heap.slot_mut(sid) {
            slot.header.ascii_state = 2;
        }
        let nv = Value::from_heap(sid);
        mark_utf8_str_val(vm, nv);
        if was_tainted && vm.taint_mode != 0 {
            vm.mark_tainted(nv);
        }
        let wres = utf8_write_back(vm, v, nv);
        vm.heap.release(nv);
        wres?;
    }
    Ok(Value::from_i48_unchecked(byte_len))
}

#[inline(never)]
fn utf8_downgrade(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let fail_ok = args.get(1).copied().map(|x| x.is_truthy(&vm.heap)).unwrap_or(false);
    let (s, was_tainted) = utf8_read_cell_str_tainted(vm, v)?;
    if s.chars().all(|c| (c as u32) <= 0xFF) {
        if v.as_heap().is_some() {
            let is_ascii = s.is_ascii();
            let sid = vm.heap.alloc(HeapObj::Str(s));
            if let Some(slot) = vm.heap.slot_mut(sid) {
                slot.header.ascii_state = if is_ascii { 1 } else { 3 };
            }
            let nv = Value::from_heap(sid);
            if was_tainted && vm.taint_mode != 0 {
                vm.mark_tainted(nv);
            }
            let wres = utf8_write_back(vm, v, nv);
            vm.heap.release(nv);
            wres?;
        }
        Ok(Value::ONE)
    } else if fail_ok {
        Ok(Value::FALSE)
    } else {
        Err("Wide character in subroutine entry\n".to_owned())
    }
}

#[inline(never)]
fn utf8_encode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let is_lvalue_target = v
        .as_heap()
        .and_then(|id| vm.heap.get(id))
        .is_some_and(|o| matches!(o, HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. }));
    if is_lvalue_target {
        let (s, was_tainted) = utf8_read_cell_str_tainted(vm, v)?;
        let encoded: String = s.as_bytes().iter().map(|&b| b as char).collect();
        let nv = utf8_alloc_maybe_tainted_str(vm, encoded, was_tainted);
        let wres = utf8_write_back(vm, v, nv);
        vm.heap.release(nv);
        wres?;
        return Ok(Value::UNDEF);
    }
    // Check if invoked via `&utf8::encode` or `goto &utf8::encode` on a tied `@_` or sparse hole
    let args_arr_opt = vm
        .frames
        .last()
        .and_then(|f| f.args_id)
        .or_else(|| {
            vm.stashes
                .get(&(SymId::MAIN, SymId::UNDERSCORE))
                .copied()
                .and_then(|gid| match vm.heap.get(gid) {
                    Some(HeapObj::Glob(g)) => g.array,
                    _ => None,
                })
        });
    if let Some(arr_id) = args_arr_opt {
        if let Some(tie_obj) = vm.tied_arrays.get_live(arr_id, &vm.heap) {
            let (s, was_tainted) = if !args.is_empty() && v.is_defined(&vm.heap) {
                utf8_read_cell_str_tainted(vm, v)?
            } else {
                vm.heap.retain(tie_obj);
                let res = call_tied_inc_method(vm, tie_obj, "FETCH", &[Value::ZERO]);
                vm.heap.release(tie_obj);
                let fv = res?.unwrap_or(Value::UNDEF);
                let mut t = vm.taint_mode != 0 && vm.is_tainted(fv);
                let f_res = if !vm.overloads.is_empty() && vm.is_overloaded(fv) {
                    vm.overload_to_perl_string_tainted_cold(fv)
                } else {
                    Ok((fv.to_perl_string(&vm.heap, &vm.interner).into_owned(), false))
                };
                vm.heap.release(fv);
                let (fs, ov_t) = f_res?;
                t |= ov_t;
                if t && vm.taint_mode != 0 {
                    vm.overload_taint_seen = true;
                }
                (fs, t)
            };
            let encoded: String = s.as_bytes().iter().map(|&b| b as char).collect();
            let nv = utf8_alloc_maybe_tainted_str(vm, encoded, was_tainted);
            vm.heap.retain(tie_obj);
            let sres = call_tied_inc_method(vm, tie_obj, "STORE", &[Value::ZERO, nv]);
            vm.heap.release(tie_obj);
            vm.heap.release(nv);
            if let Some(rv) = sres? {
                vm.heap.release(rv);
            }
            return Ok(Value::UNDEF);
        }
        if !args.is_empty() && v.is_undef() {
            let should_write = matches!(
                vm.heap.get(arr_id),
                Some(HeapObj::Array(arr)) if arr.len() == args.len() && !arr.is_empty() && arr[0].is_undef()
            );
            if should_write {
                if vm.is_readonly(arr_id)
                    || vm.is_readonly_match_array(arr_id)
                    || vm.is_readonly_array_elem(arr_id, 0)
                {
                    return Err(vm.err_at("Modification of a read-only value attempted"));
                }
                let nv = vm.heap.alloc_str(String::new());
                let old = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(arr_id) {
                    let prev = arr[0];
                    arr[0] = nv;
                    Some(prev)
                } else {
                    vm.heap.release(nv);
                    None
                };
                if let Some(ov) = old {
                    vm.heap.release(ov);
                }
                if let Some(set) = vm.deleted_array_slots.get_mut(&arr_id) {
                    set.remove(&0);
                }
                return Ok(Value::UNDEF);
            }
        }
    }
    if !args.is_empty() {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    Ok(Value::UNDEF)
}

#[inline(never)]
fn utf8_decode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let is_lvalue_target = v
        .as_heap()
        .and_then(|id| vm.heap.get(id))
        .is_some_and(|o| {
            matches!(
                o,
                HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }
            )
        });
    if !args.is_empty() && !is_lvalue_target {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let (s, was_tainted) = utf8_read_cell_str_tainted(vm, v)?;
    let mut bytes = Vec::with_capacity(s.len());
    for c in s.chars() {
        let code = c as u32;
        if code > 0xFF {
            return Ok(Value::FALSE);
        }
        bytes.push(code as u8);
    }
    match String::from_utf8(bytes) {
        Ok(decoded) => {
            let non_ascii = !decoded.is_ascii();
            if v.as_heap().is_some() {
                let nv = if non_ascii {
                    let sid = vm.heap.alloc(HeapObj::Str(decoded));
                    if let Some(slot) = vm.heap.slot_mut(sid) {
                        slot.header.ascii_state = 2;
                    }
                    let val = Value::from_heap(sid);
                    mark_utf8_str_val(vm, val);
                    if was_tainted && vm.taint_mode != 0 {
                        vm.mark_tainted(val);
                    }
                    val
                } else {
                    utf8_alloc_maybe_tainted_str(vm, decoded, was_tainted)
                };
                let wres = utf8_write_back(vm, v, nv);
                vm.heap.release(nv);
                wres?;
            }
            Ok(Value::ONE)
        }
        Err(_) => Ok(Value::FALSE),
    }
}

#[inline(never)]
fn utf8_true(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let (cur, owned) = utf8_read_slot_val_maybe_tied(vm, v)?;
    let flag = is_utf8_flagged(vm, cur);
    if vm.taint_mode != 0 && (vm.is_tainted(v) || vm.is_tainted(cur)) {
        vm.overload_taint_seen = true;
    }
    if owned {
        vm.heap.release(cur);
    }
    Ok(if flag { Value::ONE } else { Value::FALSE })
}

fn utf8_valid(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ONE)
}

fn config_import(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let from_pkg = vm.interner.intern("Config");
    let cur_pkg = vm.current_package();
    let to_pkg = if cur_pkg == from_pkg {
        vm.caller_package()
    } else {
        cur_pkg
    };
    if to_pkg == from_pkg {
        return Ok(Value::ONE);
    }
    let cfg_sym = vm.interner.intern("Config");
    vm.check_stash_write_allowed(to_pkg, "Config")?;
    let src_hid = vm.get_global_hash(from_pkg, cfg_sym);
    let dst_gid = vm.get_or_create_glob(to_pkg, cfg_sym);
    vm.heap.retain_id(src_hid);
    let old_hid = if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(dst_gid) {
        g.hash.replace(src_hid)
    } else {
        vm.heap.release_id(src_hid);
        None
    };
    if let Some(oh) = old_hid {
        vm.heap.release_id(oh);
    }
    vm.vars_imported.insert((to_pkg, b'%', cfg_sym));
    for e in &mut vm.container_ic4 {
        e.1 = SymId::EMPTY;
    }
    Ok(Value::ONE)
}

fn tm_emit(vm: &mut Vm, ok: bool, name: &str) -> VmResult<Value> {
    vm.tap_count += 1;
    let n = vm.tap_count;
    let line = if name.is_empty() {
        if ok { format!("ok {}\n", n) } else { format!("not ok {}\n", n) }
    } else if ok {
        format!("ok {} - {}\n", n, name)
    } else {
        format!("not ok {} - {}\n", n, name)
    };
    vm.write_to_handle(None, line.as_bytes())?;
    Ok(if ok { Value::ONE } else { Value::ZERO })
}

#[cold]
#[inline(never)]
fn tm_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let tm_pkg = vm.interner.intern("Test::More");
    let cur_pkg = vm.current_package();
    let caller_pkg = if cur_pkg == tm_pkg {
        vm.caller_package()
    } else {
        cur_pkg
    };
    export_symbols(vm, tm_pkg, caller_pkg, &[])?;
    if args.len() > 1 {
        let rv = tm_plan(vm, args[1..].to_vec(), Context::Void)?;
        vm.heap.release(rv);
    }
    Ok(Value::ONE)
}

fn tm_plan(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() >= 2 {
        let k = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
        if k == "tests" {
            let n = args[1].to_i64(&vm.heap);
            vm.tap_planned = Some(n as usize);
            vm.write_to_handle(None, format!("1..{}\n", n).as_bytes())?;
        }
    }
    Ok(Value::ONE)
}

fn tm_ok(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let ok = args.first().map(|v| v.is_truthy(&vm.heap)).unwrap_or(false);
    let name = args.get(1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    tm_emit(vm, ok, &name)
}

fn tm_is(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let got = args.first().copied().unwrap_or(Value::UNDEF);
    let exp = args.get(1).copied().unwrap_or(Value::UNDEF);
    let name = args.get(2).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let ok = match (got.is_defined(&vm.heap), exp.is_defined(&vm.heap)) {
        (false, false) => true,
        (true, true) => {
            got.to_perl_string(&vm.heap, &vm.interner) == exp.to_perl_string(&vm.heap, &vm.interner)
        }
        _ => false,
    };
    tm_emit(vm, ok, &name)
}

fn tm_isnt(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let got = args.first().copied().unwrap_or(Value::UNDEF);
    let exp = args.get(1).copied().unwrap_or(Value::UNDEF);
    let name = args.get(2).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let ok = got.to_perl_string(&vm.heap, &vm.interner) != exp.to_perl_string(&vm.heap, &vm.interner);
    tm_emit(vm, ok, &name)
}

fn tm_like(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let got = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let rx_v = args.get(1).copied().unwrap_or(Value::UNDEF);
    let name = args.get(2).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let matched = if let Some(id) = rx_v.as_heap().filter(|id| matches!(vm.heap.get(*id), Some(HeapObj::Regex(_)))) {
        let rx = match vm.heap.get(id) {
            Some(HeapObj::Regex(r)) => r.clone(),
            _ => unreachable!(),
        };
        let mut mctx = vm.make_match_context();
        let ok = rx.find_from_with_ctx(&got, 0, &mut mctx).is_some();
        if let Some(err) = mctx.oom_error.take() {
            return Err(err);
        }
        if mctx.fallback_bytes_added != 0 {
            vm.sync_lazy_regex_budget()?;
        }
        vm.charge_mctx_steps(mctx.budget.steps_used)?;
        ok
    } else {
        let pat = rx_v.to_perl_string(&vm.heap, &vm.interner).into_owned();
        match vm.get_or_compile_regex_cached(&pat, crate::regex_engine::RegexFlags::default()) {
            Ok(r) => {
                let mut mctx = vm.make_match_context();
                let ok = r.find_from_with_ctx(&got, 0, &mut mctx).is_some();
                if let Some(err) = mctx.oom_error.take() {
                    return Err(err);
                }
                if mctx.fallback_bytes_added != 0 {
                    vm.sync_lazy_regex_budget()?;
                }
                vm.charge_mctx_steps(mctx.budget.steps_used)?;
                ok
            }
            Err(e) if Vm::is_fatal_budget_err(&e) => return Err(e),
            Err(_) => false,
        }
    };
    tm_emit(vm, matched, &name)
}

fn tm_unlike(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let got = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let rx_v = args.get(1).copied().unwrap_or(Value::UNDEF);
    let name = args.get(2).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let matched = if let Some(id) = rx_v.as_heap().filter(|id| matches!(vm.heap.get(*id), Some(HeapObj::Regex(_)))) {
        let rx = match vm.heap.get(id) {
            Some(HeapObj::Regex(r)) => r.clone(),
            _ => unreachable!(),
        };
        let mut mctx = vm.make_match_context();
        let ok = rx.find_from_with_ctx(&got, 0, &mut mctx).is_some();
        if let Some(err) = mctx.oom_error.take() {
            return Err(err);
        }
        if mctx.fallback_bytes_added != 0 {
            vm.sync_lazy_regex_budget()?;
        }
        vm.charge_mctx_steps(mctx.budget.steps_used)?;
        ok
    } else {
        let pat = rx_v.to_perl_string(&vm.heap, &vm.interner).into_owned();
        match vm.get_or_compile_regex_cached(&pat, crate::regex_engine::RegexFlags::default()) {
            Ok(r) => {
                let mut mctx = vm.make_match_context();
                let ok = r.find_from_with_ctx(&got, 0, &mut mctx).is_some();
                if let Some(err) = mctx.oom_error.take() {
                    return Err(err);
                }
                if mctx.fallback_bytes_added != 0 {
                    vm.sync_lazy_regex_budget()?;
                }
                vm.charge_mctx_steps(mctx.budget.steps_used)?;
                ok
            }
            Err(e) if Vm::is_fatal_budget_err(&e) => return Err(e),
            Err(_) => false,
        }
    };
    tm_emit(vm, !matched, &name)
}

fn tm_cmp_ok(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let a = args.first().copied().unwrap_or(Value::UNDEF);
    let op = args.get(1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let b = args.get(2).copied().unwrap_or(Value::UNDEF);
    let name = args.get(3).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let ok = match op.as_str() {
        "==" => a.to_f64(&vm.heap) == b.to_f64(&vm.heap),
        "!=" => a.to_f64(&vm.heap) != b.to_f64(&vm.heap),
        "<" => a.to_f64(&vm.heap) < b.to_f64(&vm.heap),
        "<=" => a.to_f64(&vm.heap) <= b.to_f64(&vm.heap),
        ">" => a.to_f64(&vm.heap) > b.to_f64(&vm.heap),
        ">=" => a.to_f64(&vm.heap) >= b.to_f64(&vm.heap),
        "eq" => a.to_perl_string(&vm.heap, &vm.interner) == b.to_perl_string(&vm.heap, &vm.interner),
        "ne" => a.to_perl_string(&vm.heap, &vm.interner) != b.to_perl_string(&vm.heap, &vm.interner),
        _ => false,
    };
    tm_emit(vm, ok, &name)
}

fn deep_eq(vm: &mut Vm, a: Value, b: Value) -> VmResult<bool> {
    let max_depth = vm.budget.max_depth;
    let mut seen: HashSet<(GcId, GcId)> = HashSet::new();
    let mut memo: HashMap<(GcId, GcId), bool> = HashMap::new();
    deep_eq_inner(vm, a, b, 0, max_depth, &mut seen, &mut memo)
}

fn deep_eq_inner(
    vm: &mut Vm,
    a: Value,
    b: Value,
    depth: usize,
    max_depth: usize,
    seen: &mut HashSet<(GcId, GcId)>,
    memo: &mut HashMap<(GcId, GcId), bool>,
) -> VmResult<bool> {
    vm.charge_mctx_steps(1)?;
    if a == b {
        return Ok(true);
    }
    if depth > max_depth {
        return Ok(false);
    }
    match (a.as_ref_target(&vm.heap), b.as_ref_target(&vm.heap)) {
        (Some(ta), Some(tb)) => {
            if let Some(&cached) = memo.get(&(ta, tb)) {
                return Ok(cached);
            }
            if !seen.insert((ta, tb)) {
                return Ok(true);
            }
            enum EqPair {
                Arr(Vec<(Value, Value)>),
                Hash(Vec<(Value, Value)>),
                False,
            }
            if (vm.is_named_capture_hash(ta) || vm.is_named_capture_hash(tb)) && vm.named_hashes_dirty {
                vm.flush_named_capture_hashes()?;
            }
            if (ta == vm.capture_arr_id || tb == vm.capture_arr_id) && vm.caret_capture_dirty {
                vm.sync_caret_capture_array_checked()?;
            }
            let pair = match (vm.heap.get(ta), vm.heap.get(tb)) {
                (Some(HeapObj::Array(aa)), Some(HeapObj::Array(ab))) => {
                    if aa.len() != ab.len() {
                        EqPair::False
                    } else {
                        EqPair::Arr(aa.iter().copied().zip(ab.iter().copied()).collect())
                    }
                }
                (Some(HeapObj::Hash(ha)), Some(HeapObj::Hash(hb))) => {
                    if ha.len() != hb.len() {
                        EqPair::False
                    } else {
                        let mut pairs = Vec::with_capacity(ha.len());
                        let mut missing = false;
                        for (k, v) in ha.entries_vec() {
                            if let Some(bv) = hb.get_str(&k) {
                                pairs.push((v, bv));
                            } else {
                                missing = true;
                                break;
                            }
                        }
                        if missing { EqPair::False } else { EqPair::Hash(pairs) }
                    }
                }
                _ => EqPair::False,
            };
            let eq = match pair {
                EqPair::Arr(pairs) | EqPair::Hash(pairs) => {
                    let mut all_ok = true;
                    for (x, y) in pairs {
                        match deep_eq_inner(vm, x, y, depth + 1, max_depth, seen, memo) {
                            Ok(true) => {}
                            Ok(false) => {
                                all_ok = false;
                                break;
                            }
                            Err(e) => {
                                seen.remove(&(ta, tb));
                                return Err(e);
                            }
                        }
                    }
                    all_ok
                }
                EqPair::False => false,
            };
            seen.remove(&(ta, tb));
            memo.insert((ta, tb), eq);
            Ok(eq)
        }
        (None, None) => Ok(
            a.to_perl_string(&vm.heap, &vm.interner) == b.to_perl_string(&vm.heap, &vm.interner),
        ),
        _ => Ok(false),
    }
}

fn tm_is_deeply(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let a = args.first().copied().unwrap_or(Value::UNDEF);
    let b = args.get(1).copied().unwrap_or(Value::UNDEF);
    let name = args.get(2).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let ok = deep_eq(vm, a, b)?;
    tm_emit(vm, ok, &name)
}

fn tm_done_testing(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if vm.tap_planned.is_none() {
        let n = vm.tap_count;
        vm.tap_planned = Some(n);
        vm.write_to_handle(None, format!("1..{}\n", n).as_bytes())?;
    }
    Ok(Value::ONE)
}

fn tm_pass(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    tm_emit(vm, true, &name)
}

fn tm_fail(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    tm_emit(vm, false, &name)
}

fn tm_diag(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut m = String::from("# ");
    for a in args {
        m.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
    }
    m.push('\n');
    if let Some(io_id) = vm.get_std_io(SymId::STDERR) {
        let _ = vm.write_to_handle(Some(Value::from_heap(io_id)), m.as_bytes());
    } else {
        let _ = vm.write_stderr(m.as_bytes());
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn re_is_regexp(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::FALSE);
    };
    let is_re = if let Some(tid) = v.as_ref_target(&vm.heap) {
        let target_is_re = match vm.heap.get(tid) {
            Some(HeapObj::Regex(_)) => true,
            Some(HeapObj::ScalarCell(inner)) => inner
                .as_heap()
                .is_some_and(|iid| matches!(vm.heap.get(iid), Some(HeapObj::Regex(_)))),
            _ => false,
        };
        target_is_re
            || vm
                .heap
                .blessed(tid)
                .map(|s| vm.interner.resolve(s) == "Regexp")
                .unwrap_or(false)
    } else if let Some(id) = v.as_heap() {
        matches!(vm.heap.get(id), Some(HeapObj::Regex(_)))
    } else {
        false
    };
    Ok(if is_re { Value::ONE } else { Value::FALSE })
}

// =========================================================================
// warnings, mro, bytes, Symbol, POSIX wait macros
// =========================================================================

#[inline(never)]
fn apply_warnings_reserved_hint(vm: &mut Vm, negated: bool, cats: Option<&[Value]>) {
    let touches_reserved = match cats {
        None | Some([]) => true,
        Some(list) => list.iter().any(|v| {
            let s = v.to_perl_string(&vm.heap, &vm.interner);
            matches!(s.as_ref(), "reserved" | "all")
        }),
    };
    if !touches_reserved {
        return;
    }
    if negated {
        vm.set_live_hint_str("__perlrs_no_warn_reserved", Some("1"));
    } else if vm.get_live_hint_str("__perlrs_no_warn_reserved").is_some() {
        vm.set_live_hint_str("__perlrs_no_warn_reserved", None);
    }
}

#[cold]
#[inline(never)]
fn ensure_core_pragma_registered(vm: &mut Vm, mod_name: &str) -> VmResult<()> {
    let (inc_key, tag) = match mod_name {
        "strict" => ("strict.pm", "<pragma:strict>"),
        "warnings" => ("warnings.pm", "<native:warnings>"),
        "utf8" => ("utf8.pm", "<native:utf8>"),
        "integer" => ("integer.pm", "<pragma:integer>"),
        "feature" => ("feature.pm", "<pragma:feature>"),
        _ => return Ok(()),
    };
    if vm.has_inc_checked(inc_key)? {
        return Ok(());
    }
    check_module_stashes_writable(vm, mod_name)?;
    let val = vm.heap.alloc_str(tag.to_owned());
    let set_res = vm.set_inc_checked(inc_key, val);
    vm.heap.release(val);
    set_res?;
    vm.module_reg_err = None;
    match mod_name {
        "strict" => {
            let pkg = vm.interner.intern("strict");
            register_native_if_absent(vm, pkg, "import", strict_import, false);
            register_native_if_absent(vm, pkg, "unimport", strict_unimport, false);
            let ver_sym = vm.interner.intern("VERSION");
            if !vm.get_global_scalar(pkg, ver_sym).is_defined(&vm.heap) {
                let ver_val = vm.heap.alloc_str("1.12".to_owned());
                vm.set_global_scalar(pkg, ver_sym, ver_val);
            }
        }
        "warnings" => {
            let pkg = SymId::WARNINGS;
            register_native_if_absent(vm, pkg, "import", warnings_import, false);
            register_native_if_absent(vm, pkg, "unimport", warnings_unimport, false);
            register_native_if_absent(vm, pkg, "enabled", warnings_enabled, false);
            register_native_if_absent(vm, pkg, "_enabled_at", warnings_enabled_at, false);
            register_native_if_absent(vm, pkg, "warn", warnings_warn, false);
            register_native_if_absent(vm, pkg, "warnif", warnings_warnif, false);
            register_native_if_absent(vm, pkg, "register_categories", warnings_register_categories, false);
            populate_warnings_bits_hash(vm);
            let ver_sym = vm.interner.intern("VERSION");
            if !vm.get_global_scalar(pkg, ver_sym).is_defined(&vm.heap) {
                let ver_val = vm.heap.alloc_str("1.51".to_owned());
                vm.set_global_scalar(pkg, ver_sym, ver_val);
            }
        }
        "utf8" => {
            let pkg = SymId::UTF8;
            register_native_if_absent(vm, pkg, "import", utf8_import, false);
            register_native_if_absent(vm, pkg, "unimport", utf8_unimport, false);
            register_native_if_absent(vm, pkg, "native_to_unicode", utf8_identity, false);
            register_native_if_absent(vm, pkg, "unicode_to_native", utf8_identity, false);
            register_native_if_absent(vm, pkg, "is_utf8", utf8_true, false);
            register_native_if_absent(vm, pkg, "upgrade", utf8_upgrade, false);
            register_native_if_absent(vm, pkg, "downgrade", utf8_downgrade, false);
            register_native_if_absent(vm, pkg, "encode", utf8_encode, false);
            register_native_if_absent(vm, pkg, "decode", utf8_decode, false);
            register_native_if_absent(vm, pkg, "valid", utf8_valid, false);
        }
        "integer" => {
            let pkg = vm.interner.intern("integer");
            register_native_if_absent(vm, pkg, "import", integer_import, false);
            register_native_if_absent(vm, pkg, "unimport", integer_unimport, false);
        }
        "feature" => {
            let pkg = vm.interner.intern("feature");
            register_native_if_absent(vm, pkg, "import", feature_import, false);
            register_native_if_absent(vm, pkg, "unimport", feature_unimport, false);
            let ver_sym = vm.interner.intern("VERSION");
            if !vm.get_global_scalar(pkg, ver_sym).is_defined(&vm.heap) {
                let ver_val = vm.heap.alloc_str("1.64".to_owned());
                vm.set_global_scalar(pkg, ver_sym, ver_val);
            }
        }
        _ => {}
    }
    if let Some(e) = vm.module_reg_err.take() {
        let _ = vm.remove_inc_checked(inc_key);
        return Err(e);
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn pragma_update_hints_bits(vm: &mut Vm, set_bits: i64, clear_bits: i64) -> VmResult<()> {
    let h_sym = vm.interner.intern("^H");
    let h_cid = vm.ensure_global_scalar_cell(SymId::MAIN, h_sym);
    if vm.is_readonly(h_cid) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let mut h_bits = vm.get_global_scalar(SymId::MAIN, h_sym).to_i64(&vm.heap);
    h_bits = (h_bits | set_bits) & !clear_bits;
    let nv = Value::from_i64(h_bits, &mut vm.heap);
    let res = vm.set_global_scalar_checked(SymId::MAIN, h_sym, nv);
    vm.heap.release(nv);
    res
}

#[cold]
#[inline(never)]
fn warnings_category_bits(cat: &str) -> [u8; 19] {
    let mut b = [0u8; 19];
    match cat {
        "all" | "default" => b.fill(0x55),
        "closure" => b[0] |= 0x04,
        "deprecated" => b[0] |= 0x10,
        "exiting" => b[0] |= 0x40,
        "glob" => b[1] |= 0x01,
        "io" => {
            b[1] |= 0x54;
            b[2] |= 0x55;
            b[14] |= 0x04;
        }
        "closed" => b[1] |= 0x10,
        "exec" => b[1] |= 0x40,
        "layer" => b[2] |= 0x01,
        "newline" => b[2] |= 0x04,
        "pipe" => b[2] |= 0x10,
        "unopened" => b[2] |= 0x40,
        "misc" => b[3] |= 0x01,
        "numeric" => b[3] |= 0x04,
        "once" => b[3] |= 0x10,
        "overflow" => b[3] |= 0x40,
        "pack" => b[4] |= 0x01,
        "portable" => b[4] |= 0x04,
        "recursion" => b[4] |= 0x10,
        "redefine" => b[4] |= 0x40,
        "regexp" => b[5] |= 0x01,
        "severe" => {
            b[5] |= 0x54;
            b[6] |= 0x05;
        }
        "debugging" => b[5] |= 0x10,
        "inplace" => b[5] |= 0x40,
        "internal" => b[6] |= 0x01,
        "malloc" => b[6] |= 0x04,
        "signal" => b[6] |= 0x10,
        "substr" => b[6] |= 0x40,
        "syntax" => {
            b[7] |= 0x55;
            b[8] |= 0x55;
            b[9] |= 0x15;
            b[11] |= 0x40;
        }
        "ambiguous" => b[7] |= 0x04,
        "bareword" => b[7] |= 0x10,
        "digit" => b[7] |= 0x40,
        "parenthesis" => b[8] |= 0x01,
        "precedence" => b[8] |= 0x04,
        "printf" => b[8] |= 0x10,
        "prototype" => b[8] |= 0x40,
        "qw" => b[9] |= 0x01,
        "reserved" => b[9] |= 0x04,
        "semicolon" => b[9] |= 0x10,
        "taint" => b[9] |= 0x40,
        "threads" => b[10] |= 0x01,
        "uninitialized" => b[10] |= 0x04,
        "unpack" => b[10] |= 0x10,
        "untie" => b[10] |= 0x40,
        "utf8" => {
            b[11] |= 0x01;
            b[12] |= 0x15;
        }
        "void" => b[11] |= 0x04,
        "imprecision" => b[11] |= 0x10,
        "illegalproto" => b[11] |= 0x40,
        "experimental" => {
            b[12] |= 0x40;
            b[13] |= 0x55;
            b[14] |= 0x51;
            b[15] |= 0x15;
            b[16] |= 0x50;
            b[17] |= 0x51;
            b[18] |= 0x15;
        }
        "experimental::smartmatch" => {
            b[13] |= 0x10;
        }
        "experimental::signatures" => {
            b[14] |= 0x01;
        }
        "experimental::bitwise" => {
            b[14] |= 0x10;
        }
        "experimental::refaliasing" => {
            b[15] |= 0x04;
        }
        "experimental::declared_refs" => {
            b[16] |= 0x10;
        }
        "experimental::isa" => {
            b[18] |= 0x04;
        }
        "experimental::try" => {
            b[18] |= 0x10;
        }
        s if s.starts_with("experimental::") => {
            b[12] |= 0x40;
        }
        _ => {}
    }
    b
}

#[cold]
#[inline(never)]
fn populate_warnings_bits_hash(vm: &mut Vm) {
    let bits_sym = vm.interner.intern("Bits");
    let hid = vm.get_global_hash(SymId::WARNINGS, bits_sym);
    if vm.is_readonly(hid)
        || vm.is_hash_restricted(hid)
        || vm.tied_hashes.contains_live(hid, &vm.heap)
    {
        return;
    }
    let already_populated = matches!(vm.heap.get(hid), Some(HeapObj::Hash(m)) if m.get("all").is_some());
    if already_populated {
        return;
    }
    const CATS: &[&str] = &[
        "all", "default", "closure", "deprecated", "exiting", "glob", "io", "closed", "exec",
        "layer", "newline", "pipe", "unopened", "misc", "numeric", "once", "overflow", "pack",
        "portable", "recursion", "redefine", "regexp", "severe", "debugging", "inplace",
        "internal", "malloc", "signal", "substr", "syntax", "ambiguous", "bareword", "digit",
        "parenthesis", "precedence", "printf", "prototype", "qw", "reserved", "semicolon",
        "taint", "threads", "uninitialized", "unpack", "untie", "utf8", "void", "imprecision",
        "illegalproto", "experimental",
    ];
    let mut pairs: Vec<(String, Value)> = Vec::with_capacity(CATS.len());
    for &c in CATS {
        let bits = warnings_category_bits(c);
        let s: String = bits.iter().map(|&x| x as char).collect();
        let v = vm.heap.alloc_str(s);
        pairs.push((c.to_owned(), v));
    }
    let mut old_vals = Vec::new();
    if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
        for (k, v) in pairs {
            if let Some(old) = m.insert(k, v) {
                old_vals.push(old);
            }
        }
    } else {
        for (_, v) in pairs {
            vm.heap.release(v);
        }
    }
    for ov in old_vals {
        vm.heap.release(ov);
    }
    let last_sym = vm.interner.intern("LAST_BIT");
    if !vm.get_global_scalar(SymId::WARNINGS, last_sym).is_defined(&vm.heap) {
        vm.set_global_scalar(SymId::WARNINGS, last_sym, Value::from_i48_unchecked(168));
    }
    let offs_sym = vm.interner.intern("Offsets");
    let offs_hid = vm.get_global_hash(SymId::WARNINGS, offs_sym);
    if !vm.is_readonly(offs_hid)
        && !vm.is_hash_restricted(offs_hid)
        && !vm.tied_hashes.contains_live(offs_hid, &vm.heap)
    {
        const OFFSETS: &[(&str, i64)] = &[
            ("all", 0), ("closure", 2), ("deprecated", 4), ("exiting", 6),
            ("glob", 8), ("io", 10), ("closed", 12), ("exec", 14),
            ("layer", 16), ("newline", 18), ("pipe", 20), ("unopened", 22),
            ("misc", 24), ("numeric", 26), ("once", 28), ("overflow", 30),
            ("pack", 32), ("portable", 34), ("recursion", 36), ("redefine", 38),
            ("regexp", 40), ("severe", 42), ("debugging", 44), ("inplace", 46),
            ("internal", 48), ("malloc", 50), ("signal", 52), ("substr", 54),
            ("syntax", 56), ("ambiguous", 58), ("bareword", 60), ("digit", 62),
            ("parenthesis", 64), ("precedence", 66), ("printf", 68), ("prototype", 70),
            ("qw", 72), ("reserved", 74), ("semicolon", 76), ("taint", 78),
            ("threads", 80), ("uninitialized", 82), ("unpack", 84), ("untie", 86),
            ("utf8", 88), ("void", 90), ("imprecision", 92), ("illegalproto", 94),
            ("experimental", 106),
        ];
        if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(offs_hid) {
            for &(k, off) in OFFSETS {
                if m.get(k).is_none() {
                    m.insert(k.to_owned(), Value::from_i48_unchecked(off));
                }
            }
        }
    }
}

#[cold]
#[inline(never)]
fn warnings_register_categories(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    populate_warnings_bits_hash(vm);
    let bits_sym = vm.interner.intern("Bits");
    let dead_sym = vm.interner.intern("DeadBits");
    let offs_sym = vm.interner.intern("Offsets");
    let last_sym = vm.interner.intern("LAST_BIT");
    let bits_hid = vm.get_global_hash(SymId::WARNINGS, bits_sym);
    let dead_hid = vm.get_global_hash(SymId::WARNINGS, dead_sym);
    let offs_hid = vm.get_global_hash(SymId::WARNINGS, offs_sym);
    let mut last_bit = vm.get_global_scalar(SymId::WARNINGS, last_sym).to_i64(&vm.heap).max(168) as usize;
    for arg in args {
        let cat = arg.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if cat.is_empty() {
            continue;
        }
        let exists = matches!(vm.heap.get(bits_hid), Some(HeapObj::Hash(m)) if m.get(&cat).is_some());
        if exists {
            continue;
        }
        let byte_idx = last_bit / 8;
        let bit_mask = 1u8 << (last_bit % 8);
        let mut bvec = vec![0u8; byte_idx + 1];
        bvec[byte_idx] = bit_mask;
        let bstr: String = bvec.iter().map(|&b| b as char).collect();
        let bv = vm.heap.alloc_str(bstr);
        if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(bits_hid) {
            if let Some(old) = m.insert(cat.clone(), bv) {
                vm.heap.release(old);
            }
        } else {
            vm.heap.release(bv);
        }
        let dead_bit = last_bit + 1;
        let dbyte = dead_bit / 8;
        let dmask = 1u8 << (dead_bit % 8);
        let mut dvec = vec![0u8; dbyte + 1];
        dvec[dbyte] = dmask;
        let dstr: String = dvec.iter().map(|&b| b as char).collect();
        let dv = vm.heap.alloc_str(dstr);
        if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(dead_hid) {
            if let Some(old) = m.insert(cat.clone(), dv) {
                vm.heap.release(old);
            }
        } else {
            vm.heap.release(dv);
        }
        if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(offs_hid) {
            if let Some(old) = m.insert(cat, Value::from_i48_unchecked(last_bit as i64)) {
                vm.heap.release(old);
            }
        }
        last_bit += 2;
    }
    vm.set_global_scalar(SymId::WARNINGS, last_sym, Value::from_i48_unchecked(last_bit as i64));
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn pragma_update_warning_bits(vm: &mut Vm, negated: bool, cats: Option<&[Value]>) -> VmResult<()> {
    let wb_sym = vm.interner.intern("^WARNING_BITS");
    let wb_cid = vm.ensure_global_scalar_cell(SymId::MAIN, wb_sym);
    if vm.is_readonly(wb_cid) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let mut cur_bytes = [0u8; 19];
    let cur = vm.get_global_scalar(SymId::MAIN, wb_sym);
    if cur.is_defined(&vm.heap) {
        let s = cur.to_perl_string(&vm.heap, &vm.interner);
        for (idx, ch) in s.chars().take(19).enumerate() {
            cur_bytes[idx] = ch as u8;
        }
    }
    let mut is_fatal = false;
    let mut is_nonfatal = false;
    let mut target_bits = [0u8; 19];
    let mut any_cat = false;
    if let Some(list) = cats {
        for &v in list {
            let s = v.to_perl_string(&vm.heap, &vm.interner);
            for part in s.split(',') {
                let p = part.trim();
                if p.is_empty() {
                    continue;
                }
                if p == "FATAL" {
                    is_fatal = true;
                    is_nonfatal = false;
                    continue;
                }
                if p == "NONFATAL" {
                    is_nonfatal = true;
                    is_fatal = false;
                    continue;
                }
                any_cat = true;
                let cb = warnings_category_bits(p);
                for i in 0..19 {
                    target_bits[i] |= cb[i];
                }
            }
        }
    }
    if !any_cat {
        target_bits.fill(0x55);
    }
    if negated {
        for i in 0..19 {
            let clear = target_bits[i] | (target_bits[i] << 1);
            cur_bytes[i] &= !clear;
        }
    } else if is_fatal {
        for i in 0..19 {
            cur_bytes[i] |= target_bits[i] | (target_bits[i] << 1);
        }
    } else if is_nonfatal {
        for i in 0..19 {
            cur_bytes[i] |= target_bits[i];
            cur_bytes[i] &= !(target_bits[i] << 1);
        }
    } else {
        for i in 0..19 {
            cur_bytes[i] |= target_bits[i];
        }
    }
    let out_s: String = cur_bytes.iter().map(|&b| b as char).collect();
    let nv = vm.heap.alloc_str(out_s);
    let res = vm.set_global_scalar_checked(SymId::MAIN, wb_sym, nv);
    vm.heap.release(nv);
    res
}

fn strict_bits_for_args(vm: &Vm, args: &[Value]) -> i64 {
    if args.is_empty() {
        return 0x0000_0002 | 0x0000_0200 | 0x0000_0400;
    }
    let mut bits = 0i64;
    for &a in args {
        match a.to_perl_string(&vm.heap, &vm.interner).as_ref() {
            "refs" => bits |= 0x0000_0002,
            "subs" => bits |= 0x0000_0200,
            "vars" => bits |= 0x0000_0400,
            _ => {}
        }
    }
    if bits == 0 {
        0x0000_0002 | 0x0000_0200 | 0x0000_0400
    } else {
        bits
    }
}

#[cold]
#[inline(never)]
fn apply_core_pragma_op(vm: &mut Vm, mod_name: &str, negated: bool, raw_args: &[Value]) -> VmResult<()> {
    match mod_name {
        "strict" => {
            let bits = strict_bits_for_args(vm, raw_args);
            if negated {
                pragma_update_hints_bits(vm, 0, bits)
            } else {
                pragma_update_hints_bits(vm, bits, 0)
            }
        }
        "warnings" => {
            let mut wargs = Vec::with_capacity(raw_args.len());
            for &v in raw_args {
                let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if s.contains(',') {
                    let f = vm.current_file();
                    let l = vm.current_line();
                    return Err(format!(
                        "Unknown warnings category '{}' at {} line {}.\nBEGIN failed--compilation aborted at {} line {}.\n",
                        s, f, l, f, l
                    ));
                }
                wargs.push(s);
            }
            let cats = if raw_args.is_empty() { None } else { Some(raw_args) };
            pragma_update_warning_bits(vm, negated, cats)?;
            apply_warnings_reserved_hint(vm, negated, cats);
            vm.apply_warnings_pragma_hints_strs(negated, &wargs);
            if negated {
                vm.warnings_unimport_seq = vm.warnings_unimport_seq.wrapping_add(1);
            } else {
                vm.warnings_import_seq = vm.warnings_import_seq.wrapping_add(1);
            }
            Ok(())
        }
        "utf8" => {
            if negated {
                pragma_update_hints_bits(vm, 0, 0x0080_0000)
            } else {
                pragma_update_hints_bits(vm, 0x0080_0000, 0)
            }
        }
        "integer" => {
            if negated {
                pragma_update_hints_bits(vm, 0, 0x0000_0001)
            } else {
                pragma_update_hints_bits(vm, 0x0000_0001, 0)
            }
        }
        "bytes" => {
            if negated {
                pragma_update_hints_bits(vm, 0, 0x0000_0008)
            } else {
                pragma_update_hints_bits(vm, 0x0000_0008, 0)
            }
        }
        "filetest" => {
            if negated {
                pragma_update_hints_bits(vm, 0, 0x0040_0000)
            } else {
                pragma_update_hints_bits(vm, 0x0040_0000, 0)
            }
        }
        "feature" => {
            let h_sym = vm.interner.intern("^H");
            let hid = vm.get_global_hash(SymId::MAIN, h_sym);
            if vm.is_named_capture_hash(hid) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            let ops: Vec<(String, Option<&'static str>)> = if negated {
                if raw_args.is_empty() {
                    vm.get_global_hash_opt(SymId::MAIN, h_sym)
                        .and_then(|hid| match vm.heap.get(hid) {
                            Some(HeapObj::Hash(m)) => Some(
                                m.keys_vec()
                                    .into_iter()
                                    .filter(|k| k.starts_with("feature_"))
                                    .map(|k| (k, None))
                                    .collect(),
                            ),
                            _ => None,
                        })
                        .unwrap_or_default()
                } else {
                    let mut out: Vec<(String, Option<&'static str>)> = Vec::new();
                    for &a in raw_args {
                        let name = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
                        let trimmed = name.trim_start_matches(':');
                        out.push((format!("feature_{}", trimmed), None));
                        if matches!(
                            trimmed,
                            "5.10" | "5.12" | "5.14" | "5.16" | "5.18" | "5.20" | "5.22"
                                | "5.24" | "5.26" | "5.28" | "5.30" | "5.32" | "5.34"
                                | "5.36" | "5.38" | "5.40" | "all"
                        ) {
                            out.push(("feature_say".to_owned(), None));
                            out.push(("feature_state".to_owned(), None));
                        }
                        if matches!(
                            trimmed,
                            "5.12" | "5.14" | "5.16" | "5.18" | "5.20" | "5.22"
                                | "5.24" | "5.26" | "5.28" | "5.30" | "5.32" | "5.34"
                                | "5.36" | "5.38" | "5.40" | "all"
                        ) {
                            out.push(("feature_unicode_strings".to_owned(), None));
                        }
                        if matches!(
                            trimmed,
                            "5.16" | "5.18" | "5.20" | "5.22" | "5.24" | "5.26" | "5.28"
                                | "5.30" | "5.32" | "5.34" | "5.36" | "5.38" | "5.40" | "all"
                        ) {
                            out.push(("feature_fc".to_owned(), None));
                            out.push(("feature_current_sub".to_owned(), None));
                            out.push(("feature_evalbytes".to_owned(), None));
                        }
                        if matches!(
                            trimmed,
                            "5.24" | "5.26" | "5.28" | "5.30" | "5.32" | "5.34"
                                | "5.36" | "5.38" | "5.40" | "all"
                        ) {
                            out.push(("feature_postderef_qq".to_owned(), None));
                        }
                        if matches!(
                            trimmed,
                            "5.27" | "5.28" | "5.30" | "5.32" | "5.34" | "5.36" | "5.38"
                                | "5.40" | "all"
                        ) {
                            out.push(("feature_bitwise".to_owned(), None));
                        }
                        if trimmed == "all" {
                            out.push(("feature_switch".to_owned(), None));
                            out.push(("feature_declared_refs".to_owned(), None));
                            out.push(("feature_refaliasing".to_owned(), None));
                        }
                    }
                    out
                }
            } else if raw_args.is_empty() {
                return Err(vm.err_at("No features specified"));
            } else {
                let mut out: Vec<(String, Option<&'static str>)> = Vec::new();
                for &a in raw_args {
                    let name = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    let trimmed = name.trim_start_matches(':');
                    out.push((format!("feature_{}", trimmed), Some("1")));
                    if matches!(
                        trimmed,
                        "5.10" | "5.12" | "5.14" | "5.16" | "5.18" | "5.20" | "5.22"
                            | "5.24" | "5.26" | "5.28" | "5.30" | "5.32" | "5.34"
                            | "5.36" | "5.38" | "5.40" | "all"
                    ) {
                        out.push(("feature_say".to_owned(), Some("1")));
                        out.push(("feature_state".to_owned(), Some("1")));
                    }
                    if matches!(
                        trimmed,
                        "5.12" | "5.14" | "5.16" | "5.18" | "5.20" | "5.22"
                            | "5.24" | "5.26" | "5.28" | "5.30" | "5.32" | "5.34"
                            | "5.36" | "5.38" | "5.40" | "all"
                    ) {
                        out.push(("feature_unicode_strings".to_owned(), Some("1")));
                    }
                    if matches!(
                        trimmed,
                        "5.16" | "5.18" | "5.20" | "5.22" | "5.24" | "5.26" | "5.28"
                            | "5.30" | "5.32" | "5.34" | "5.36" | "5.38" | "5.40" | "all"
                    ) {
                        out.push(("feature_fc".to_owned(), Some("1")));
                        out.push(("feature_current_sub".to_owned(), Some("1")));
                        out.push(("feature_evalbytes".to_owned(), Some("1")));
                    }
                    if matches!(
                        trimmed,
                        "5.24" | "5.26" | "5.28" | "5.30" | "5.32" | "5.34"
                            | "5.36" | "5.38" | "5.40" | "all"
                    ) {
                        out.push(("feature_postderef_qq".to_owned(), Some("1")));
                    }
                    if matches!(
                        trimmed,
                        "5.27" | "5.28" | "5.30" | "5.32" | "5.34" | "5.36" | "5.38"
                            | "5.40" | "all"
                    ) {
                        out.push(("feature_bitwise".to_owned(), Some("1")));
                    }
                    if trimmed == "all" {
                        out.push(("feature_declared_refs".to_owned(), Some("1")));
                        out.push(("feature_refaliasing".to_owned(), Some("1")));
                    }
                }
                out
            };
            let prev_bundle = {
                let h = vm.get_global_scalar(SymId::MAIN, h_sym).to_i64(&vm.heap);
                ((h as u64) & 0x3c00_0000) >> 26
            };
            let clear_all_features = negated && raw_args.is_empty();
            let mut bundle_seed: Vec<(&'static str, Option<&'static str>)> = Vec::new();
            if !clear_all_features && matches!(prev_bundle, 1..=5) {
                bundle_seed.push(("feature_say", Some("1")));
                bundle_seed.push(("feature_state", Some("1")));
                bundle_seed.push(("feature_switch", Some("1")));
                if prev_bundle >= 2 {
                    bundle_seed.push(("feature_unicode_strings", Some("1")));
                }
                if prev_bundle >= 3 {
                    bundle_seed.push(("feature_fc", Some("1")));
                    bundle_seed.push(("feature_current_sub", Some("1")));
                    bundle_seed.push(("feature_evalbytes", Some("1")));
                }
                if prev_bundle >= 4 {
                    bundle_seed.push(("feature_postderef_qq", Some("1")));
                }
                if prev_bundle >= 5 {
                    bundle_seed.push(("feature_bitwise", Some("1")));
                }
            }
            for (k, _) in &bundle_seed {
                vm.check_hash_write_allowed(hid, k)?;
            }
            for (k, v) in &ops {
                if v.is_some() {
                    vm.check_hash_write_allowed(hid, k)?;
                } else {
                    vm.check_hash_delete_allowed(hid, k)?;
                }
            }
            if clear_all_features {
                let set_bits = if ops.is_empty() { 0 } else { 0x0002_0000 };
                pragma_update_hints_bits(vm, set_bits, 0x3c00_0000)?;
            } else {
                pragma_update_hints_bits(vm, 0x3c02_0000, 0)?;
            }
            for (k, v) in bundle_seed {
                vm.set_live_hint_str_checked(k, v)?;
            }
            for (k, v) in ops {
                vm.set_live_hint_str_checked(&k, v)?;
            }
            Ok(())
        }
        "locale" => {
            let h_sym = vm.interner.intern("^H");
            let hid = vm.get_global_hash(SymId::MAIN, h_sym);
            if vm.is_named_capture_hash(hid) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            if negated {
                vm.check_hash_delete_allowed(hid, "locale")?;
                pragma_update_hints_bits(vm, 0x0002_0000, 0x0000_0004)?;
                vm.set_live_hint_str_checked("locale", None)?;
            } else {
                vm.check_hash_write_allowed(hid, "locale")?;
                pragma_update_hints_bits(vm, 0x0000_0004 | 0x0002_0000, 0)?;
                vm.set_live_hint_str_checked("locale", Some("1"))?;
            }
            Ok(())
        }
        "charnames" => {
            if !negated {
                let h_sym = vm.interner.intern("^H");
                let hid = vm.get_global_hash(SymId::MAIN, h_sym);
                if vm.is_named_capture_hash(hid) {
                    return Err(vm.err_at("Modification of a read-only value attempted"));
                }
                vm.check_hash_write_allowed(hid, "charnames_full")?;
                pragma_update_hints_bits(vm, 0x0002_0000, 0)?;
                vm.set_live_hint_str_checked("charnames_full", Some("1"))?;
            }
            Ok(())
        }
        "less" => {
            if negated {
                vm.set_live_hint_str_checked("less", None)
            } else {
                vm.set_live_hint_str_checked("less", Some("1"))
            }
        }
        "sort" => {
            if negated {
                vm.set_live_hint_str_checked("sort", None)
            } else {
                let mode = raw_args
                    .first()
                    .map(|&v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
                    .unwrap_or_else(|| "stable".to_owned());
                vm.set_live_hint_str_checked("sort", Some(&mode))
            }
        }
        _ => Ok(()),
    }
}

#[cold]
#[inline(never)]
fn strict_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "strict", false, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn strict_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "strict", true, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn utf8_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "utf8", false, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn utf8_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "utf8", true, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn integer_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "integer", false, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn integer_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "integer", true, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn bytes_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "bytes", false, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn bytes_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "bytes", true, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn filetest_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "filetest", false, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn filetest_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "filetest", true, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn feature_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "feature", false, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn feature_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "feature", true, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn locale_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "locale", false, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn locale_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "locale", true, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn charnames_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "charnames", false, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn charnames_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "charnames", true, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn less_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "less", false, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn less_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "less", true, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn sort_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "sort", false, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn sort_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    apply_core_pragma_op(vm, "sort", true, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn vars_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let vars_pkg = vm.interner.intern("vars");
    let cur_pkg = vm.current_package();
    let caller_pkg = if cur_pkg == vars_pkg {
        vm.caller_package()
    } else {
        cur_pkg
    };
    for &arg in args.iter().skip(1) {
        let raw = arg.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if raw.is_empty() {
            continue;
        }
        let (sigil, rest) = match raw.as_bytes()[0] {
            b'$' | b'@' | b'%' | b'&' | b'*' => (raw.as_bytes()[0], &raw[1..]),
            _ => {
                return Err(vm.err_at(&format!("'{}' is not a valid variable name", raw)));
            }
        };
        if rest.is_empty() {
            return Err(vm.err_at(&format!("'{}' is not a valid variable name", raw)));
        }
        let (pkg, short) = vm.split_symref_name(rest, caller_pkg)?;
        let short_s = vm.interner.resolve(short).to_owned();
        vm.check_stash_write_allowed(pkg, &short_s)?;
        match sigil {
            b'$' => {
                let _ = vm.ensure_global_scalar_cell(pkg, short);
                vm.vars_imported.insert((pkg, b'$', short));
            }
            b'@' => {
                let _ = vm.get_global_array(pkg, short);
                vm.vars_imported.insert((pkg, b'@', short));
            }
            b'%' => {
                let _ = vm.get_global_hash(pkg, short);
                vm.vars_imported.insert((pkg, b'%', short));
            }
            _ => {
                let _ = vm.get_or_create_glob(pkg, short);
            }
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn experimental_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let raw_args = args.get(1..).unwrap_or(&[]);
    if raw_args.is_empty() {
        return Ok(Value::ONE);
    }
    let wb_sym = vm.interner.intern("^WARNING_BITS");
    let wb_cid = vm.ensure_global_scalar_cell(SymId::MAIN, wb_sym);
    if vm.is_readonly(wb_cid) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let mut feat_args: Vec<Value> = raw_args.to_vec();
    let mut extra_vals: Vec<Value> = Vec::new();
    let mut warn_cats: Vec<Value> = Vec::with_capacity(raw_args.len() + 1);
    for &a in raw_args {
        let name = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if name == "declared_refs" {
            let ra = vm.heap.alloc_str("refaliasing".to_owned());
            feat_args.push(ra);
            extra_vals.push(ra);
            warn_cats.push(vm.heap.alloc_str("experimental::refaliasing".to_owned()));
        }
        warn_cats.push(vm.heap.alloc_str(format!("experimental::{}", name)));
    }
    let fres = apply_core_pragma_op(vm, "feature", false, feat_args.as_slice());
    for v in extra_vals {
        vm.heap.release(v);
    }
    if let Err(e) = fres {
        for v in warn_cats {
            vm.heap.release(v);
        }
        return Err(e);
    }
    let wres = pragma_update_warning_bits(vm, true, Some(warn_cats.as_slice()));
    for v in warn_cats {
        vm.heap.release(v);
    }
    wres?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn experimental_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let raw_args = args.get(1..).unwrap_or(&[]);
    if raw_args.is_empty() {
        return Ok(Value::ONE);
    }
    let wb_sym = vm.interner.intern("^WARNING_BITS");
    let wb_cid = vm.ensure_global_scalar_cell(SymId::MAIN, wb_sym);
    if vm.is_readonly(wb_cid) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    apply_core_pragma_op(vm, "feature", true, raw_args)?;
    let mut warn_cats: Vec<Value> = Vec::with_capacity(raw_args.len());
    for &a in raw_args {
        let name = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
        warn_cats.push(vm.heap.alloc_str(format!("experimental::{}", name)));
    }
    let wres = pragma_update_warning_bits(vm, false, Some(warn_cats.as_slice()));
    for v in warn_cats {
        vm.heap.release(v);
    }
    wres?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn lib_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let import_args = args.get(1..).unwrap_or(&[]);
    if import_args.is_empty() {
        return Ok(Value::ONE);
    }
    let inc_id = vm.get_global_array(SymId::MAIN, SymId::INC);
    if let Some(tie_obj) = vm.tied_arrays.get_live(inc_id, &vm.heap) {
        if let Some(rv) = call_tied_inc_method(vm, tie_obj, "UNSHIFT", import_args)? {
            vm.heap.release(rv);
        }
        return Ok(Value::ONE);
    }
    if vm.is_readonly(inc_id)
        || vm.is_readonly_match_array(inc_id)
        || shared_is_readonly(vm, inc_id)
    {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let added = import_args.len();
    for &a in import_args.iter().rev() {
        vm.heap.retain(a);
        if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(inc_id) {
            arr.insert(0, a);
        }
    }
    if added > 0 {
        if !vm.elem_ref_cells.is_empty() {
            vm.splice_array_elem_refs(inc_id, 0, &[], added);
        }
        if !vm.readonly_array_elems.is_empty() {
            vm.shift_readonly_array_elems_right(inc_id, 0, added);
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn lib_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let remove_args = args.get(1..).unwrap_or(&[]);
    if remove_args.is_empty() {
        return Ok(Value::ONE);
    }
    let mut to_remove: HashSet<String> = HashSet::with_capacity(remove_args.len());
    for &a in remove_args {
        to_remove.insert(a.to_perl_string(&vm.heap, &vm.interner).into_owned());
    }
    let inc_id = vm.get_global_array(SymId::MAIN, SymId::INC);
    if let Some(tie_obj) = vm.tied_arrays.get_live(inc_id, &vm.heap) {
        let cur = read_inc_array(vm)?;
        let mut kept: Vec<Value> = Vec::with_capacity(cur.len());
        for v in cur {
            let s = v.to_perl_string(&vm.heap, &vm.interner);
            if !v.is_defined(&vm.heap) || !to_remove.contains(s.as_ref()) {
                kept.push(v);
            } else {
                vm.heap.release(v);
            }
        }
        let ss_res = call_tied_inc_method(
            vm,
            tie_obj,
            "STORESIZE",
            &[Value::from_i48_unchecked(kept.len() as i64)],
        );
        if let Err(e) = ss_res {
            for v in kept {
                vm.heap.release(v);
            }
            return Err(e);
        }
        if let Ok(Some(rv)) = ss_res {
            vm.heap.release(rv);
        }
        for (idx, v) in kept.into_iter().enumerate() {
            let st_res = call_tied_inc_method(
                vm,
                tie_obj,
                "STORE",
                &[Value::from_i48_unchecked(idx as i64), v],
            );
            vm.heap.release(v);
            if let Some(rv) = st_res? {
                vm.heap.release(rv);
            }
        }
        return Ok(Value::ONE);
    }
    if vm.is_readonly(inc_id)
        || vm.is_readonly_match_array(inc_id)
        || shared_is_readonly(vm, inc_id)
    {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let removed_vals: Vec<Value> = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(inc_id) {
        let mut kept = Vec::with_capacity(arr.len());
        let mut rem = Vec::new();
        for v in arr.drain(..) {
            let is_match = if let Some((b, l)) = v.as_small_str() {
                std::str::from_utf8(&b[..l]).is_ok_and(|s| to_remove.contains(s))
            } else {
                false
            };
            if is_match {
                rem.push(v);
            } else {
                kept.push(v);
            }
        }
        *arr = kept;
        rem
    } else {
        Vec::new()
    };
    for v in removed_vals {
        vm.heap.release(v);
    }
    // Also remove heap-string matches (need immutable heap borrow for to_perl_string)
    let mut keep_mask: Vec<bool> = Vec::new();
    if let Some(HeapObj::Array(arr)) = vm.heap.get(inc_id) {
        keep_mask.reserve(arr.len());
        for &v in arr {
            let s = v.to_perl_string(&vm.heap, &vm.interner);
            keep_mask.push(!to_remove.contains(s.as_ref()));
        }
    }
    if keep_mask.iter().any(|&k| !k) {
        let mut dropped = Vec::new();
        if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(inc_id) {
            let mut kept = Vec::with_capacity(arr.len());
            for (v, k) in arr.drain(..).zip(keep_mask) {
                if k {
                    kept.push(v);
                } else {
                    dropped.push(v);
                }
            }
            *arr = kept;
        }
        for v in dropped {
            vm.heap.release(v);
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn if_pragma_dispatch(vm: &mut Vm, args: Vec<Value>, negated: bool) -> VmResult<Value> {
    let import_args = args.get(1..).unwrap_or(&[]);
    if import_args.len() >= 2 && import_args[0].is_truthy(&vm.heap) {
        let if_pkg = vm.interner.intern("if");
        let cur_pkg = vm.current_package();
        let caller_pkg = if cur_pkg == if_pkg {
            vm.caller_package()
        } else {
            cur_pkg
        };
        let target = vm.require_untainted_str(import_args[1], "dependency in require")?;
        let rest = if import_args.len() > 2 {
            let mut out = Vec::with_capacity(import_args.len() - 2);
            for &v in &import_args[2..] {
                vm.heap.retain(v);
                out.push(v);
            }
            Some(out)
        } else {
            None
        };
        load_module(vm, &target, negated, rest, caller_pkg)?;
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn if_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if_pragma_dispatch(vm, args, false)
}

#[cold]
#[inline(never)]
fn if_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if_pragma_dispatch(vm, args, true)
}

#[cold]
#[inline(never)]
fn subs_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let subs_pkg = vm.interner.intern("subs");
    let cur_pkg = vm.current_package();
    let caller_pkg = if cur_pkg == subs_pkg {
        vm.caller_package()
    } else {
        cur_pkg
    };
    for &arg in args.iter().skip(1) {
        let sname = arg.to_perl_string(&vm.heap, &vm.interner).into_owned();
        vm.check_stash_write_allowed(caller_pkg, &sname)?;
        let sym = vm.interner.intern(&sname);
        vm.declare_perl_sub_stub(caller_pkg, sym);
        vm.record_builtin_override_sub(caller_pkg, sym);
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn fields_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let fields_pkg = vm.interner.intern("fields");
    let cur_pkg = vm.current_package();
    let caller_pkg = if cur_pkg == fields_pkg {
        vm.caller_package()
    } else {
        cur_pkg
    };
    let fields_sym = vm.interner.intern("FIELDS");
    vm.check_stash_new_glob_allowed(caller_pkg, fields_sym)?;
    let hid = vm.get_global_hash(caller_pkg, fields_sym);
    let mut next_idx = match vm.heap.get(hid) {
        Some(HeapObj::Hash(m)) => m.len() as i64 + 1,
        _ => 1,
    };
    for &arg in args.iter().skip(1) {
        let fname = arg.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if let Some(tie_obj) = vm.tied_hashes.get_live(hid, &vm.heap) {
            let kv = vm.heap.alloc_str(fname);
            let ex_res = call_tied_inc_method(vm, tie_obj, "EXISTS", &[kv]);
            let already = match ex_res {
                Ok(Some(rv)) => {
                    let t = rv.is_truthy(&vm.heap);
                    vm.heap.release(rv);
                    t
                }
                Ok(None) => false,
                Err(e) => {
                    vm.heap.release(kv);
                    return Err(e);
                }
            };
            if !already {
                if let Some(tie_obj2) = vm.tied_hashes.get_live(hid, &vm.heap) {
                    let val = Value::from_i48_unchecked(next_idx);
                    let st_res = call_tied_inc_method(vm, tie_obj2, "STORE", &[kv, val]);
                    vm.heap.release(kv);
                    if let Some(rv) = st_res? {
                        vm.heap.release(rv);
                    }
                    next_idx += 1;
                    continue;
                }
            }
            vm.heap.release(kv);
            continue;
        }
        let already = matches!(
            vm.heap.get(hid),
            Some(HeapObj::Hash(m)) if m.get_str(&fname).is_some()
        );
        if !already {
            if vm.is_named_capture_hash(hid) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            vm.check_hash_write_allowed(hid, &fname)?;
            let val = Value::from_i48_unchecked(next_idx);
            if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                m.insert(fname, val);
                next_idx += 1;
            }
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn warnings_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let raw_args = if args.len() > 1 { &args[1..] } else { &[] };
    apply_core_pragma_op(vm, "warnings", false, raw_args)?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn warnings_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let raw_args = if args.len() > 1 { &args[1..] } else { &[] };
    apply_core_pragma_op(vm, "warnings", true, raw_args)?;
    Ok(Value::ONE)
}

fn warnings_noop(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn effective_caller_warnings_mask(vm: &Vm, depth: usize) -> u32 {
    let mut mask = vm.caller_warnings_mask(depth);
    if (mask & !warn_flags::SPECIAL_BITS) == 0 {
        if let Some(idx) = vm.frames.len().checked_sub(1 + depth) {
            let f = &vm.frames[idx];
            if let Some(sub) = vm.subs.get(f.func_id as usize) {
                if sub.is_eval
                    && !sub.uses_warnings
                    && (sub.warnings_mask & !warn_flags::SPECIAL_BITS) != 0
                {
                    let ip = (f.ip as usize).min(sub.ops.len());
                    let had_explicit_set = sub.ops[..ip]
                        .iter()
                        .any(|op| matches!(op, Op::SetWarnings { .. }));
                    if !had_explicit_set {
                        mask |= sub.warnings_mask;
                    }
                }
            }
        }
    }
    mask
}

#[cold]
#[inline(never)]
fn warnings_category_enabled(vm: &mut Vm, cat: &str, mask: u32) -> bool {
    match cat {
        "reserved" => {
            (mask & warn_flags::SYNTAX) != 0
                && vm.current_frame_hint_str("__perlrs_no_warn_reserved").is_none()
                && vm.get_live_hint_str("__perlrs_no_warn_reserved").is_none()
        }
        "imprecision" => {
            (mask & warn_flags::IMPRECISION) != 0 && (mask & warn_flags::IMPRECISION_OFF) == 0
        }
        "taint" => (mask & warn_flags::TAINT) != 0 && (mask & warn_flags::TAINT_OFF) == 0,
        "misc" => (mask & warn_flags::MISC) != 0 && (mask & warn_flags::MISC_OFF) == 0,
        "redefine" => (mask & warn_flags::REDEFINE) != 0 && (mask & warn_flags::REDEFINE_OFF) == 0,
        "prototype" => {
            (mask & warn_flags::PROTOTYPE) != 0 && (mask & warn_flags::PROTOTYPE_OFF) == 0
        }
        "utf8" | "non_unicode" | "surrogate" | "nonchar" => {
            (mask & warn_flags::UTF8) != 0 && (mask & warn_flags::UTF8_OFF) == 0
        }
        "experimental::regex_sets" => (mask & warn_flags::REGEX_SETS_OFF) == 0,
        "experimental::uniprop_wildcards" => (mask & warn_flags::UNIPROP_WILDCARDS_OFF) == 0,
        "experimental::const_attr" => (mask & warn_flags::CONST_ATTR_OFF) == 0,
        "experimental::try" => (mask & warn_flags::TRY_OFF) == 0,
        "experimental" => {
            let all_exp = warn_flags::CONST_ATTR_OFF
                | warn_flags::TRY_OFF
                | warn_flags::REGEX_SETS_OFF
                | warn_flags::UNIPROP_WILDCARDS_OFF;
            (mask & all_exp) != all_exp
        }
        _ => {
            let bits = crate::bytecode::warn_flags::from_category(cat);
            bits != 0 && (mask & bits) != 0
        }
    }
}

fn warnings_enabled(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cat = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_else(|| "all".to_owned());
    let mask = effective_caller_warnings_mask(vm, 0);
    Ok(if warnings_category_enabled(vm, &cat, mask) {
        Value::ONE
    } else {
        Value::FALSE
    })
}

fn warnings_enabled_at(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cat = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_else(|| "all".to_owned());
    let depth = args.get(1).map(|v| v.to_i64(&vm.heap).max(0) as usize).unwrap_or(0);
    let mask = effective_caller_warnings_mask(vm, depth);
    Ok(if warnings_category_enabled(vm, &cat, mask) {
        Value::ONE
    } else {
        Value::FALSE
    })
}

fn warnings_warn(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut msg = String::new();
    let start = if args.len() > 1 { 1 } else { 0 };
    for a in &args[start..] {
        msg.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
    }
    if !msg.ends_with('\n') {
        msg.push_str(&format!(" at {} line {}.\n", vm.current_file(), vm.current_line()));
    }
    vm.write_stderr(msg.as_bytes())?;
    Ok(Value::ONE)
}

fn warnings_warnif(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let _ = (vm, args, ctx);
    Ok(Value::ONE)
}

#[inline(never)]
fn mro_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mro_pkg = vm.interner.intern("mro");
    let cur_pkg = vm.current_package();
    let caller = if cur_pkg == mro_pkg {
        vm.caller_package()
    } else {
        cur_pkg
    };
    for a in args.into_iter().skip(1) {
        let s = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if s == "c3" {
            vm.mro_c3_pkgs.insert(caller);
            vm.bump_isa_epoch();
        } else if s == "dfs" {
            vm.mro_c3_pkgs.remove(&caller);
            vm.bump_isa_epoch();
        }
    }
    Ok(Value::ONE)
}

#[inline(never)]
fn mro_get_linear_isa(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let pkg_name = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_else(|| "main".to_owned());
    let pkg_sym = vm.interner.intern(&pkg_name);
    let force_c3 = match args.get(1) {
        Some(ty_v) if ty_v.is_defined(&vm.heap) => {
            let ty = ty_v.to_perl_string(&vm.heap, &vm.interner);
            match ty.as_ref() {
                "c3" => Some(true),
                "dfs" => Some(false),
                other => return Err(format!("Invalid mro name: '{}'\n", other)),
            }
        }
        _ => None,
    };
    let isa = vm.linear_isa_checked(pkg_sym, force_c3)?;
    let mut vals = Vec::with_capacity(isa.len());
    for sym in isa {
        if sym == SymId::UNIVERSAL && pkg_sym != SymId::UNIVERSAL {
            let explicit_univ = vm
                .get_global_array_opt(pkg_sym, SymId::ISA)
                .and_then(|aid| match vm.heap.get(aid) {
                    Some(HeapObj::Array(arr)) => Some(
                        arr.iter()
                            .any(|v| v.to_perl_string(&vm.heap, &vm.interner) == "UNIVERSAL"),
                    ),
                    _ => None,
                })
                .unwrap_or(false);
            if !explicit_univ {
                continue;
            }
        }
        vals.push(vm.heap.alloc_str(vm.interner.resolve(sym).to_owned()));
    }
    let aid = vm.heap.alloc(HeapObj::Array(vals));
    let r = vm.heap.alloc_ref(aid);
    vm.heap.release_id(aid);
    Ok(r)
}

fn mro_set_mro(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let pkg_name = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
    let ty = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
    let pkg_sym = vm.interner.intern(&pkg_name);
    match ty.as_str() {
        "c3" => {
            vm.mro_c3_pkgs.insert(pkg_sym);
            vm.bump_isa_epoch();
            Ok(Value::ONE)
        }
        "dfs" => {
            vm.mro_c3_pkgs.remove(&pkg_sym);
            vm.bump_isa_epoch();
            Ok(Value::ONE)
        }
        _ => Err(format!("Invalid mro name: '{}'\n", ty)),
    }
}

fn mro_get_mro(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let pkg_name = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_else(|| "main".to_owned());
    let pkg_sym = vm.interner.intern(&pkg_name);
    let m = if vm.mro_c3_pkgs.contains(&pkg_sym) {
        "c3"
    } else {
        "dfs"
    };
    Ok(vm.heap.alloc_str_slice(m))
}

fn mro_invalidate(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    vm.bump_isa_epoch();
    Ok(Value::ONE)
}

fn mro_get_pkg_gen(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let g = if let Some(&v) = args.first() {
        let name = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
        let pkg_sym = vm.interner.intern(&name);
        vm.get_pkg_gen(pkg_sym)
    } else {
        vm.pkg_gen_epoch()
    };
    Ok(Value::from_i64(g as i64, &mut vm.heap))
}

fn mro_get_isarev(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let target = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_else(|| "main".to_owned());
    let target_equivs = vm.stash_equiv_names(&target);
    let target_syms: Vec<SymId> = target_equivs.iter().map(|s| vm.interner.intern(s)).collect();
    let all_pkgs = vm.all_known_packages();
    let mut subs = Vec::new();
    for p in all_pkgs {
        if target_syms.contains(&p) {
            continue;
        }
        let isa = vm.linear_isa(p);
        if isa.iter().any(|ip| target_syms.contains(ip)) {
            let name = vm.interner.resolve(p).to_owned();
            if !vm.is_secondary_stash_alias(&name) {
                subs.push(vm.heap.alloc_str(name));
            }
        }
    }
    let aid = vm.heap.alloc(HeapObj::Array(subs));
    let rid = vm.heap.alloc(HeapObj::Ref(aid));
    Ok(Value::from_heap(rid))
}

fn mro_is_universal(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let target = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    if target == "UNIVERSAL" {
        return Ok(Value::ONE);
    }
    let target_sym = vm.interner.intern(&target);
    let u_isa = vm.linear_isa(SymId::UNIVERSAL);
    Ok(if u_isa.contains(&target_sym) { Value::ONE } else { Value::FALSE })
}

#[inline(never)]
fn val_bytes_for_bytes_pragma(vm: &mut Vm, v: Value) -> VmResult<Vec<u8>> {
    if !vm.overloads.is_empty() && vm.is_overloaded(v) {
        let (s, ov_tainted) = vm.overload_to_perl_string_tainted_cold(v)?;
        if ov_tainted && vm.taint_mode != 0 {
            vm.overload_taint_seen = true;
        }
        return Ok(perl_str_to_raw_bytes(&s, false));
    }
    let u = is_utf8_flagged(vm, v);
    let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
    Ok(perl_str_to_raw_bytes(&s, u))
}

#[inline(never)]
pub(crate) fn bytes_length(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let (v, owned) = if let Some(&a) = args.first() {
        (a, false)
    } else {
        vm.get_underscore_maybe_tied()?
    };
    let res = if !v.is_defined(&vm.heap) {
        Ok(Value::UNDEF)
    } else {
        val_bytes_for_bytes_pragma(vm, v).map(|b| Value::from_i48_unchecked(b.len() as i64))
    };
    if owned {
        vm.heap.release(v);
    }
    res
}

#[inline(never)]
pub(crate) fn bytes_substr(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let mut any_tainted = vm.taint_mode != 0 && vm.is_tainted(args[0]);
    let (target_v, target_owned) = utf8_read_slot_val_maybe_tied(vm, args[0])?;
    if vm.taint_mode != 0 && vm.is_tainted(target_v) {
        any_tainted = true;
    }
    let prev_ov_taint = vm.overload_taint_seen;
    vm.overload_taint_seen = false;
    let raw_res = val_bytes_for_bytes_pragma(vm, target_v);
    if target_owned {
        vm.heap.release(target_v);
    }
    if vm.taint_mode != 0 && vm.overload_taint_seen {
        any_tainted = true;
    }
    let mut raw = match raw_res {
        Ok(b) => b,
        Err(e) => {
            vm.overload_taint_seen = prev_ov_taint || any_tainted;
            return Err(e);
        }
    };
    let total = raw.len() as i64;
    if vm.taint_mode != 0 && vm.is_tainted(args[1]) {
        any_tainted = true;
    }
    vm.overload_taint_seen = false;
    let mut off = match stdlib_val_to_i64(vm, args[1]) {
        Ok(v) => v,
        Err(e) => {
            vm.overload_taint_seen = prev_ov_taint || any_tainted;
            return Err(e);
        }
    };
    if vm.taint_mode != 0 && vm.overload_taint_seen {
        any_tainted = true;
    }
    if off < 0 {
        off = (total + off).max(0);
    }
    let start = (off as usize).min(raw.len());
    let end = if args.len() >= 3 && args[2].is_defined(&vm.heap) {
        if vm.taint_mode != 0 && vm.is_tainted(args[2]) {
            any_tainted = true;
        }
        vm.overload_taint_seen = false;
        let len = match stdlib_val_to_i64(vm, args[2]) {
            Ok(v) => v,
            Err(e) => {
                vm.overload_taint_seen = prev_ov_taint || any_tainted;
                return Err(e);
            }
        };
        if vm.taint_mode != 0 && vm.overload_taint_seen {
            any_tainted = true;
        }
        if len < 0 {
            (total + len).max(start as i64) as usize
        } else {
            (start as i64 + len).min(total) as usize
        }
    } else {
        if args.len() >= 3 && vm.taint_mode != 0 && vm.is_tainted(args[2]) {
            any_tainted = true;
        }
        raw.len()
    };
    let slice = raw[start..end.max(start)].to_vec();
    if args.len() >= 4 {
        let is_writable = args[0].as_heap().is_some_and(|id| {
            matches!(
                vm.heap.get(id),
                Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. })
            )
        });
        if !is_writable {
            vm.overload_taint_seen = prev_ov_taint || any_tainted;
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        if vm.taint_mode != 0 && vm.is_tainted(args[3]) {
            any_tainted = true;
        }
        vm.overload_taint_seen = false;
        let repl_bytes = match val_bytes_for_bytes_pragma(vm, args[3]) {
            Ok(b) => b,
            Err(e) => {
                vm.overload_taint_seen = prev_ov_taint || any_tainted;
                return Err(e);
            }
        };
        if vm.taint_mode != 0 && vm.overload_taint_seen {
            any_tainted = true;
        }
        raw.splice(start..end.max(start), repl_bytes);
        let new_s = raw_bytes_to_perl_str(&raw);
        if let Err(e) = vm.check_str_budget(new_s.len()) {
            vm.overload_taint_seen = prev_ov_taint || any_tainted;
            return Err(e);
        }
        if let Err(e) = vm.check_heap_budget_add(new_s.len()) {
            vm.overload_taint_seen = prev_ov_taint || any_tainted;
            return Err(e);
        }
        let nv = utf8_alloc_maybe_tainted_str(vm, new_s, any_tainted);
        let wb = utf8_write_back(vm, args[0], nv);
        vm.heap.release(nv);
        if let Err(e) = wb {
            vm.overload_taint_seen = prev_ov_taint || any_tainted;
            return Err(e);
        }
    }
    let slice_s = raw_bytes_to_perl_str(&slice);
    if let Err(e) = vm.check_str_budget(slice_s.len()) {
        vm.overload_taint_seen = prev_ov_taint || any_tainted;
        return Err(e);
    }
    vm.overload_taint_seen = prev_ov_taint || any_tainted;
    Ok(utf8_alloc_maybe_tainted_str(vm, slice_s, any_tainted))
}

pub(crate) fn bytes_chr(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let (v, owned) = if let Some(&a) = args.first() {
        (a, false)
    } else {
        vm.get_underscore_maybe_tied()?
    };
    let res = stdlib_val_to_i64(vm, v).map(|code| {
        let b = (code & 0xFF) as u8;
        vm.heap.alloc_str((b as char).to_string())
    });
    if owned {
        vm.heap.release(v);
    }
    res
}

pub(crate) fn bytes_ord(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let (v, owned) = if let Some(&a) = args.first() {
        (a, false)
    } else {
        vm.get_underscore_maybe_tied()?
    };
    let res = if !v.is_defined(&vm.heap) {
        Ok(Value::UNDEF)
    } else {
        val_bytes_for_bytes_pragma(vm, v)
            .map(|raw| Value::from_i48_unchecked(raw.first().copied().unwrap_or(0) as i64))
    };
    if owned {
        vm.heap.release(v);
    }
    res
}

#[inline(never)]
pub(crate) fn bytes_index(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::from_i48_unchecked(-1));
    }
    let hay = val_bytes_for_bytes_pragma(vm, args[0])?;
    let needle = val_bytes_for_bytes_pragma(vm, args[1])?;
    let pos = if let Some(&pv) = args.get(2) {
        (stdlib_val_to_i64(vm, pv)?.max(0) as usize).min(hay.len())
    } else {
        0
    };
    if needle.is_empty() {
        return Ok(Value::from_i48_unchecked(pos as i64));
    }
    match hay[pos..].windows(needle.len()).position(|w| w == needle.as_slice()) {
        Some(rel) => Ok(Value::from_i48_unchecked((pos + rel) as i64)),
        None => Ok(Value::from_i48_unchecked(-1)),
    }
}

pub(crate) fn bytes_rindex(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::from_i48_unchecked(-1));
    }
    let hay = val_bytes_for_bytes_pragma(vm, args[0])?;
    let needle = val_bytes_for_bytes_pragma(vm, args[1])?;
    let limit = if let Some(&lv) = args.get(2) {
        Some(stdlib_val_to_i64(vm, lv)?.max(0) as usize)
    } else {
        None
    };
    if needle.is_empty() {
        let p = limit.unwrap_or(hay.len()).min(hay.len());
        return Ok(Value::from_i48_unchecked(p as i64));
    }
    let max_start = limit
        .map(|l| (l + needle.len()).min(hay.len()))
        .unwrap_or(hay.len());
    if needle.len() > max_start {
        return Ok(Value::from_i48_unchecked(-1));
    }
    match hay[..max_start]
        .windows(needle.len())
        .rposition(|w| w == needle.as_slice())
    {
        Some(idx) => Ok(Value::from_i48_unchecked(idx as i64)),
        None => Ok(Value::from_i48_unchecked(-1)),
    }
}

#[inline(never)]
fn sym_gensym(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let seq = GENSYM_SEQ.fetch_add(1, Ordering::Relaxed);
    let pkg = vm.interner.intern("Symbol");
    let name = vm.interner.intern(&format!("GEN{}", seq));
    let io_id = vm.heap.alloc_io(IoObj::from_in_memory_read(Vec::new()));
    let gid = vm.heap.alloc(HeapObj::Glob(Box::new(GlobObj {
        package: pkg,
        name,
        io: Some(io_id),
        ..Default::default()
    })));
    let r = vm.heap.alloc_ref(gid);
    vm.heap.release_id(gid);
    Ok(r)
}

#[cold]
#[inline(never)]
fn sym_geniosym(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let io_id = vm.heap.alloc_io(IoObj::from_in_memory_read(Vec::new()));
    let io_pkg = vm.interner.intern("IO::Handle");
    vm.heap.set_blessed(io_id, Some(io_pkg));
    let r = vm.heap.alloc_ref(io_id);
    vm.heap.release_id(io_id);
    Ok(r)
}

#[cold]
#[inline(never)]
fn sym_qualify_to_ref(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&first) = args.first() else {
        return Ok(Value::UNDEF);
    };
    if let Some(tid) = first.as_ref_target(&vm.heap) {
        if matches!(vm.heap.get(tid), Some(HeapObj::Glob(_) | HeapObj::Io(_))) {
            vm.heap.retain(first);
            return Ok(first);
        }
    }
    if first
        .as_heap()
        .is_some_and(|id| matches!(vm.heap.get(id), Some(HeapObj::Glob(_) | HeapObj::Io(_))))
    {
        if let Some(id) = first.as_heap() {
            return Ok(vm.heap.alloc_ref(id));
        }
    }
    let name = first.to_perl_string(&vm.heap, &vm.interner).into_owned();
    let default_pkg = if let Some(pkg_v) = args.get(1) {
        let pkg_s = pkg_v.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if pkg_s.is_empty() || pkg_s == "main" {
            SymId::MAIN
        } else {
            vm.intern_checked(&pkg_s)?
        }
    } else {
        let sym_pkg = vm.interner.intern("Symbol");
        let cur_pkg = vm.current_package();
        if cur_pkg == sym_pkg {
            vm.caller_package()
        } else {
            cur_pkg
        }
    };
    let (pkg_sym, sym) = vm.split_symref_name(&name, default_pkg)?;
    vm.check_stash_new_glob_allowed(pkg_sym, sym)?;
    let gid = vm.get_or_create_glob(pkg_sym, sym);
    Ok(vm.heap.alloc_ref(gid))
}

#[cold]
#[inline(never)]
fn sym_delete_package(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let pkg_raw = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let pkg_clean = pkg_raw.trim_end_matches("::");
    if pkg_clean.is_empty() || pkg_clean == "main" {
        return Ok(Value::UNDEF);
    }
    let pkg_sym = vm.interner.intern(pkg_clean);
    let stash_name = format!("{}::", pkg_clean);
    let stash_sym = vm.interner.intern(&stash_name);
    let mut target_hids: Vec<GcId> = Vec::new();
    if let Some(hid) = vm.get_global_hash_opt(pkg_sym, SymId::EMPTY) {
        target_hids.push(hid);
    }
    if let Some(hid) = vm.get_global_hash_opt(SymId::MAIN, stash_sym) {
        if !target_hids.contains(&hid) {
            target_hids.push(hid);
        }
    }
    for (&hid, &(p, g)) in &vm.stash_hashes {
        if p == pkg_sym && vm.heap.is_alive_gen(hid, g) && !target_hids.contains(&hid) {
            target_hids.push(hid);
        }
    }
    for &hid in &target_hids {
        if vm.is_readonly(hid) || vm.is_hash_restricted(hid) || vm.is_named_capture_hash(hid) {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        vm.check_hash_clear_allowed(hid)?;
        if !vm.readonly_hash_keys.is_empty() {
            let gen = vm.heap.gen_of(hid);
            if vm
                .readonly_hash_keys
                .iter()
                .any(|&(h, g, _)| h == hid && g == gen)
            {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
        }
    }
    for hid in target_hids {
        if let Some(tie_obj) = vm.tied_hashes.get_live(hid, &vm.heap) {
            if let Some(rv) = call_tied_inc_method(vm, tie_obj, "CLEAR", &[])? {
                vm.heap.release(rv);
            }
            continue;
        }
        let old = if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
            Some(std::mem::replace(m.as_mut(), PerlHash::new()))
        } else {
            None
        };
        if let Some(m) = old {
            for v in m.into_values_vec() {
                vm.heap.release(v);
            }
        }
    }
    Ok(Value::ONE)
}

fn sym_qualify(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let name = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    if name.contains("::") {
        Ok(vm.heap.alloc_str(name))
    } else {
        let pkg = args
            .get(1)
            .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
            .unwrap_or_else(|| {
                let sym_pkg = vm.interner.intern("Symbol");
                let cur_pkg = vm.current_package();
                let target = if cur_pkg == sym_pkg {
                    vm.caller_package()
                } else {
                    cur_pkg
                };
                vm.interner.resolve(target).to_owned()
            });
        Ok(vm.heap.alloc_str(format!("{}::{}", pkg, name)))
    }
}

fn posix_wifexited(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let st = if let Some(&v) = args.first() { stdlib_val_to_i64(vm, v)? } else { 0 };
    Ok(if (st & 0x7f) == 0 { Value::ONE } else { Value::ZERO })
}

fn posix_wexitstatus(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let st = if let Some(&v) = args.first() { stdlib_val_to_i64(vm, v)? } else { 0 };
    Ok(Value::from_i48_unchecked((st >> 8) & 0xff))
}

fn posix_wifsignaled(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let st = if let Some(&v) = args.first() { stdlib_val_to_i64(vm, v)? } else { 0 };
    let sig = st & 0x7f;
    Ok(if sig != 0 && sig != 0x7f { Value::ONE } else { Value::ZERO })
}

fn posix_wtermsig(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let st = if let Some(&v) = args.first() { stdlib_val_to_i64(vm, v)? } else { 0 };
    Ok(Value::from_i48_unchecked(st & 0x7f))
}

fn posix_wifstopped(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let st = if let Some(&v) = args.first() { stdlib_val_to_i64(vm, v)? } else { 0 };
    Ok(if (st & 0xff) == 0x7f { Value::ONE } else { Value::ZERO })
}

fn posix_wstopsig(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let st = if let Some(&v) = args.first() { stdlib_val_to_i64(vm, v)? } else { 0 };
    Ok(Value::from_i48_unchecked((st >> 8) & 0xff))
}

// =========================================================================
// Socket, IO::Socket::INET, IO::Socket::UNIX
// =========================================================================

#[inline(never)]
fn parse_ipv4_host(vm: &Vm, host: &str) -> Option<[u8; 4]> {
    let h = host.trim();
    if h.eq_ignore_ascii_case("localhost") {
        return Some([127, 0, 0, 1]);
    }
    if h.is_empty() {
        return Some([0, 0, 0, 0]);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Ok(ip) = h.parse::<Ipv4Addr>() {
            return Some(ip.octets());
        }
        if let Ok(addrs) = vm.sysops.dns_resolve(h, 0) {
            for sa in addrs {
                if let std::net::SocketAddr::V4(v4) = sa {
                    return Some(v4.ip().octets());
                }
            }
        }
    }
    let _ = vm;
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() == 4 {
        let mut oct = [0u8; 4];
        for (i, p) in parts.iter().enumerate() {
            oct[i] = p.parse::<u8>().ok()?;
        }
        return Some(oct);
    }
    None
}

fn sock_inet_aton(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&host_v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let host = if !vm.overloads.is_empty() && vm.is_overloaded(host_v) {
        vm.overload_to_perl_string(host_v)?
    } else {
        host_v.to_perl_string(&vm.heap, &vm.interner).into_owned()
    };
    match parse_ipv4_host(vm, &host) {
        Some(oct) => Ok(vm.heap.alloc_str(raw_bytes_to_perl_str(&oct))),
        None => Ok(Value::UNDEF),
    }
}

fn sock_inet_ntoa(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let s = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
        vm.overload_to_perl_string(v)?
    } else {
        v.to_perl_string(&vm.heap, &vm.interner).into_owned()
    };
    let b = perl_str_to_raw_bytes(&s, false);
    if b.len() < 4 {
        return Ok(Value::UNDEF);
    }
    Ok(vm.heap.alloc_str(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])))
}

fn sock_pack_in(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let port = if !vm.overloads.is_empty() && vm.is_overloaded(args[0]) {
        vm.overload_to_f64(args[0])? as i64 as u16
    } else {
        args[0].to_i64(&vm.heap) as u16
    };
    let s = if !vm.overloads.is_empty() && vm.is_overloaded(args[1]) {
        vm.overload_to_perl_string(args[1])?
    } else {
        args[1].to_perl_string(&vm.heap, &vm.interner).into_owned()
    };
    let b = perl_str_to_raw_bytes(&s, false);
    let ip = if b.len() >= 4 {
        [b[0], b[1], b[2], b[3]]
    } else {
        [0, 0, 0, 0]
    };
    let packed = pack_sockaddr_in_bytes(port, ip);
    Ok(vm.heap.alloc_str(raw_bytes_to_perl_str(&packed)))
}

fn sock_unpack_in(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let s = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
        vm.overload_to_perl_string(v)?
    } else {
        v.to_perl_string(&vm.heap, &vm.interner).into_owned()
    };
    let b = perl_str_to_raw_bytes(&s, false);
    let Some((port, ip)) = unpack_sockaddr_in_bytes(&b) else {
        return Ok(Value::UNDEF);
    };
    let port_v = Value::from_i48_unchecked(port as i64);
    let ip_v = vm.heap.alloc_str(raw_bytes_to_perl_str(&ip));
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.push(port_v);
        vm.list_buf.push(ip_v);
        vm.list_written = true;
        Ok(Value::from_i48_unchecked(2))
    } else {
        vm.heap.release(ip_v);
        Ok(port_v)
    }
}

fn sock_sockaddr_in(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    if args.len() >= 2 {
        sock_pack_in(vm, args, ctx)
    } else {
        sock_unpack_in(vm, args, ctx)
    }
}

fn sock_pack_un(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let path = match args.first() {
        Some(&v) if !vm.overloads.is_empty() && vm.is_overloaded(v) => vm.overload_to_perl_string(v)?,
        Some(&v) => v.to_perl_string(&vm.heap, &vm.interner).into_owned(),
        None => String::new(),
    };
    let packed = pack_sockaddr_un_bytes(&path);
    Ok(vm.heap.alloc_str(raw_bytes_to_perl_str(&packed)))
}

fn sock_unpack_un(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let s = if !vm.overloads.is_empty() && vm.is_overloaded(v) {
        vm.overload_to_perl_string(v)?
    } else {
        v.to_perl_string(&vm.heap, &vm.interner).into_owned()
    };
    let b = perl_str_to_raw_bytes(&s, false);
    match unpack_sockaddr_un_bytes(&b) {
        Some(p) => Ok(vm.heap.alloc_str(p)),
        None => Ok(Value::UNDEF),
    }
}

fn sock_sockaddr_un(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let s = match args.first() {
        Some(&v) if !vm.overloads.is_empty() && vm.is_overloaded(v) => vm.overload_to_perl_string(v)?,
        Some(&v) => v.to_perl_string(&vm.heap, &vm.interner).into_owned(),
        None => String::new(),
    };
    if s.len() >= 2 && s.as_bytes()[0] <= 128 && s.contains('\0') {
        sock_unpack_un(vm, args, ctx)
    } else {
        sock_pack_un(vm, args, ctx)
    }
}

fn sock_getprotobyname(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let name = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let num = match name.as_str() {
        "ip" => 0,
        "icmp" => 1,
        "tcp" => 6,
        "udp" => 17,
        _ => return Ok(Value::UNDEF),
    };
    let nv = Value::from_i48_unchecked(num);
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.push(vm.heap.alloc_str(name));
        vm.list_buf.push(vm.heap.alloc_str(String::new()));
        vm.list_buf.push(nv);
        vm.list_written = true;
        Ok(Value::from_i48_unchecked(3))
    } else {
        Ok(nv)
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[inline(never)]
fn split_host_port(spec: &str) -> (String, Option<u16>) {
    if let Some((h, p)) = spec.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_owned(), Some(port));
        }
    }
    (spec.to_owned(), None)
}

#[cfg(not(target_arch = "wasm32"))]
#[inline(never)]
fn wrap_blessed_io(vm: &mut Vm, pkg_name: &str, io: IoObj) -> Value {
    let io_id = vm.heap.alloc_io(io);
    let pkg = vm.interner.intern(pkg_name);
    vm.heap.set_blessed(io_id, Some(pkg));
    let r = vm.heap.alloc_ref(io_id);
    vm.heap.release_id(io_id);
    r
}

#[inline(never)]
fn io_inet_new(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = args;
        set_os_errno(vm, 38);
        return Ok(Value::UNDEF);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut local_addr: Option<String> = None;
        let mut local_port: Option<u16> = None;
        let mut peer_addr: Option<String> = None;
        let mut peer_port: Option<u16> = None;
        let mut listen: Option<i64> = None;
        let mut reuse_addr = false;

        let rest = if args.len() > 1 { &args[1..] } else { &[] };
        if rest.len() == 1 {
            let spec = vm.require_untainted_str(rest[0], "dependency in connect")?;
            let (h, p) = split_host_port(&spec);
            peer_addr = Some(h);
            peer_port = p;
        } else {
            let mut i = 0;
            while i + 1 < rest.len() {
                let k = rest[i].to_perl_string(&vm.heap, &vm.interner).into_owned();
                let v = rest[i + 1];
                match k.as_str() {
                    "LocalAddr" | "LocalHost" => {
                        let s = vm.require_untainted_str(v, "dependency in bind")?;
                        let (h, p) = split_host_port(&s);
                        local_addr = Some(h);
                        if p.is_some() && local_port.is_none() {
                            local_port = p;
                        }
                    }
                    "LocalPort" => {
                        local_port = Some(vm.require_untainted_i64(v, "dependency in bind")?.max(0) as u16);
                    }
                    "PeerAddr" | "PeerHost" => {
                        let s = vm.require_untainted_str(v, "dependency in connect")?;
                        let (h, p) = split_host_port(&s);
                        peer_addr = Some(h);
                        if p.is_some() && peer_port.is_none() {
                            peer_port = p;
                        }
                    }
                    "PeerPort" => {
                        peer_port = Some(vm.require_untainted_i64(v, "dependency in connect")?.max(0) as u16);
                    }
                    "Listen" => {
                        if v.is_defined(&vm.heap) {
                            listen = Some(vm.require_untainted_i64(v, "dependency in listen")?);
                        }
                    }
                    "ReuseAddr" | "Reuse" => {
                        reuse_addr = v.is_truthy(&vm.heap);
                    }
                    _ => {}
                }
                i += 2;
            }
        }
        let _ = reuse_addr;
        let cls = args
            .first()
            .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
            .unwrap_or_else(|| "IO::Socket::INET".to_owned());

        if listen.is_some() || (peer_addr.is_none() && (local_addr.is_some() || local_port.is_some())) {
            let host = local_addr.unwrap_or_else(|| "0.0.0.0".to_owned());
            let ip = parse_ipv4_host(vm, &host).unwrap_or([0, 0, 0, 0]);
            let port = local_port.unwrap_or(0);
            let bind_addr = format!("{}:{}", Ipv4Addr::from(ip), port);
            match vm.sysops.tcp_bind(&bind_addr) {
                Ok(listener) => Ok(wrap_blessed_io(vm, &cls, IoObj::from_tcp_listener(listener))),
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        } else {
            let host = peer_addr.unwrap_or_else(|| "127.0.0.1".to_owned());
            let port = peer_port.unwrap_or(0);
            let connect_addr = if let Some(ip) = parse_ipv4_host(vm, &host) {
                format!("{}:{}", Ipv4Addr::from(ip), port)
            } else {
                format!("{}:{}", host, port)
            };
            match vm.sysops.tcp_connect(&connect_addr) {
                Ok(stream) => {
                    Ok(wrap_blessed_io(vm, &cls, IoObj::from_tcp_stream(stream)))
                }
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        }
    }
}

#[inline(never)]
fn io_inet_accept(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (args, ctx);
        set_os_errno(vm, 38);
        return Ok(Value::UNDEF);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let Some(&self_v) = args.first() else {
            return Ok(Value::UNDEF);
        };
        let Some(io_id) = resolve_io_id_ext(vm, self_v) else {
            return Ok(Value::UNDEF);
        };
        let cls = vm
            .heap
            .blessed(io_id)
            .map(|s| vm.interner.resolve(s).to_owned())
            .unwrap_or_else(|| "IO::Socket::INET".to_owned());
        let accepted = match vm.heap.get(io_id) {
            Some(HeapObj::Io(io)) => match &io.inner {
                IoInner::TcpListener(l) => l.accept(),
                _ => return Ok(Value::UNDEF),
            },
            _ => return Ok(Value::UNDEF),
        };
        match accepted {
            Ok((stream, sa)) => {
                let conn_val = wrap_blessed_io(vm, &cls, IoObj::from_tcp_stream(stream));
                if ctx == Context::List {
                    let packed = match sa {
                        std::net::SocketAddr::V4(v4) => {
                            pack_sockaddr_in_bytes(v4.port(), v4.ip().octets())
                        }
                        std::net::SocketAddr::V6(_) => {
                            pack_sockaddr_in_bytes(sa.port(), [127, 0, 0, 1])
                        }
                    };
                    let pv = vm.heap.alloc_str(raw_bytes_to_perl_str(&packed));
                    vm.list_buf.clear();
                    vm.heap.retain(conn_val);
                    vm.list_buf.push(conn_val);
                    vm.list_buf.push(pv);
                    vm.list_written = true;
                }
                Ok(conn_val)
            }
            Err(e) => {
                set_os_errno(vm, e.raw_os_error().unwrap_or(22));
                Ok(Value::UNDEF)
            }
        }
    }
}

#[inline(never)]
fn io_inet_addr(vm: &Vm, self_v: Value, peer: bool) -> Option<(u16, String)> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (vm, self_v, peer);
        None
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let io_id = resolve_io_id_ext(vm, self_v)?;
        let HeapObj::Io(io) = vm.heap.get(io_id)? else {
            return None;
        };
        let sa = match &io.inner {
            IoInner::TcpListener(l) if !peer => l.local_addr().ok()?,
            IoInner::TcpStream(s) => {
                if peer {
                    s.peer_addr().ok()?
                } else {
                    s.local_addr().ok()?
                }
            }
            _ => return None,
        };
        Some((sa.port(), sa.ip().to_string()))
    }
}

#[inline(never)]
fn io_inet_sockport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((port, _)) = args.first().and_then(|&v| io_inet_addr(vm, v, false)) else {
        return Ok(Value::UNDEF);
    };
    Ok(Value::from_i48_unchecked(port as i64))
}

fn io_inet_sockhost(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((_, host)) = args.first().and_then(|&v| io_inet_addr(vm, v, false)) else {
        return Ok(Value::UNDEF);
    };
    Ok(vm.heap.alloc_str(host))
}

fn io_inet_peerport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((port, _)) = args.first().and_then(|&v| io_inet_addr(vm, v, true)) else {
        return Ok(Value::UNDEF);
    };
    Ok(Value::from_i48_unchecked(port as i64))
}

fn io_inet_peerhost(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((_, host)) = args.first().and_then(|&v| io_inet_addr(vm, v, true)) else {
        return Ok(Value::UNDEF);
    };
    Ok(vm.heap.alloc_str(host))
}

fn io_inet_connected(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let ok = args
        .first()
        .and_then(|&v| io_inet_addr(vm, v, true))
        .is_some();
    Ok(if ok { Value::ONE } else { Value::UNDEF })
}

#[inline(never)]
fn io_unix_new(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
    {
        let _ = args;
        set_os_errno(vm, 38);
        return Ok(Value::UNDEF);
    }
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    {
        let mut local: Option<String> = None;
        let mut peer: Option<String> = None;
        let mut listen: Option<i64> = None;
        let rest = if args.len() > 1 { &args[1..] } else { &[] };
        if rest.len() == 1 {
            peer = Some(vm.require_untainted_str(rest[0], "dependency in connect")?);
        } else {
            let mut i = 0;
            while i + 1 < rest.len() {
                let k = rest[i].to_perl_string(&vm.heap, &vm.interner).into_owned();
                let v = rest[i + 1];
                match k.as_str() {
                    "Local" => {
                        local = Some(vm.require_untainted_str(v, "dependency in bind")?);
                    }
                    "Peer" => {
                        peer = Some(vm.require_untainted_str(v, "dependency in connect")?);
                    }
                    "Listen" => {
                        if v.is_defined(&vm.heap) {
                            listen = Some(vm.require_untainted_i64(v, "dependency in listen")?);
                        }
                    }
                    _ => {}
                }
                i += 2;
            }
        }
        let cls = args
            .first()
            .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
            .unwrap_or_else(|| "IO::Socket::UNIX".to_owned());
        if listen.is_some() || (peer.is_none() && local.is_some()) {
            let path = local.unwrap_or_default();
            match vm.sysops.unix_bind(Path::new(&path)) {
                Ok(listener) => {
                    let mut io = IoObj::from_unix_listener(listener);
                    io.name = path;
                    Ok(wrap_blessed_io(vm, &cls, io))
                }
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        } else {
            let path = peer.unwrap_or_default();
            match vm.sysops.unix_connect(Path::new(&path)) {
                Ok(stream) => {
                    let mut io = IoObj::from_unix_stream(stream);
                    io.name = path;
                    Ok(wrap_blessed_io(vm, &cls, io))
                }
                Err(e) => {
                    set_os_errno(vm, e.errno());
                    Ok(Value::UNDEF)
                }
            }
        }
    }
}

#[inline(never)]
fn io_unix_accept(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
    {
        let _ = (args, ctx);
        set_os_errno(vm, 38);
        return Ok(Value::UNDEF);
    }
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    {
        let Some(&self_v) = args.first() else {
            return Ok(Value::UNDEF);
        };
        let Some(io_id) = resolve_io_id_ext(vm, self_v) else {
            return Ok(Value::UNDEF);
        };
        let cls = vm
            .heap
            .blessed(io_id)
            .map(|s| vm.interner.resolve(s).to_owned())
            .unwrap_or_else(|| "IO::Socket::UNIX".to_owned());
        let accepted = match vm.heap.get(io_id) {
            Some(HeapObj::Io(io)) => match &io.inner {
                IoInner::UnixListener(l) => l.accept(),
                _ => return Ok(Value::UNDEF),
            },
            _ => return Ok(Value::UNDEF),
        };
        match accepted {
            Ok((stream, ua)) => {
                let conn_val = wrap_blessed_io(vm, &cls, IoObj::from_unix_stream(stream));
                if ctx == Context::List {
                    let path = ua
                        .as_pathname()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let pv = vm
                        .heap
                        .alloc_str(raw_bytes_to_perl_str(&pack_sockaddr_un_bytes(&path)));
                    vm.list_buf.clear();
                    vm.heap.retain(conn_val);
                    vm.list_buf.push(conn_val);
                    vm.list_buf.push(pv);
                    vm.list_written = true;
                }
                Ok(conn_val)
            }
            Err(e) => {
                set_os_errno(vm, e.raw_os_error().unwrap_or(22));
                Ok(Value::UNDEF)
            }
        }
    }
}

fn io_unix_hostpath(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
    {
        let _ = (vm, args);
        return Ok(Value::UNDEF);
    }
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    {
        let Some(io_id) = args.first().and_then(|&v| resolve_io_id_ext(vm, v)) else {
            return Ok(Value::UNDEF);
        };
        let path_opt = match vm.heap.get(io_id) {
            Some(HeapObj::Io(io)) => match &io.inner {
                IoInner::UnixListener(l) => l
                    .local_addr()
                    .ok()
                    .and_then(|a| a.as_pathname().map(|p| p.to_string_lossy().into_owned()))
                    .or_else(|| Some(io.name.clone())),
                IoInner::UnixStream(s) => s
                    .local_addr()
                    .ok()
                    .and_then(|a| a.as_pathname().map(|p| p.to_string_lossy().into_owned())),
                _ => None,
            },
            _ => None,
        };
        match path_opt {
            Some(p) => Ok(vm.heap.alloc_str(p)),
            None => Ok(Value::UNDEF),
        }
    }
}

fn io_unix_peerpath(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(not(all(unix, not(target_arch = "wasm32"))))]
    {
        let _ = (vm, args);
        return Ok(Value::UNDEF);
    }
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    {
        let Some(io_id) = args.first().and_then(|&v| resolve_io_id_ext(vm, v)) else {
            return Ok(Value::UNDEF);
        };
        let path_opt = match vm.heap.get(io_id) {
            Some(HeapObj::Io(io)) => match &io.inner {
                IoInner::UnixStream(s) => s
                    .peer_addr()
                    .ok()
                    .and_then(|a| a.as_pathname().map(|p| p.to_string_lossy().into_owned()))
                    .or_else(|| Some(io.name.clone())),
                _ => None,
            },
            _ => None,
        };
        match path_opt {
            Some(p) => Ok(vm.heap.alloc_str(p)),
            None => Ok(Value::UNDEF),
        }
    }
}

fn io_sock_autoflush(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(io_id) = args.first().and_then(|&v| resolve_io_id_ext(vm, v)) else {
        return Ok(Value::UNDEF);
    };
    let new_val = args
        .get(1)
        .map(|nv| nv.is_truthy(&vm.heap))
        .unwrap_or(true);
    if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
        let prev = io.autoflush;
        io.autoflush = new_val;
        Ok(Value::from_bool(prev))
    } else {
        Ok(Value::UNDEF)
    }
}

fn io_sock_close(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(io_id) = args.first().and_then(|&v| resolve_io_id_ext(vm, v)) else {
        return Ok(Value::ZERO);
    };
    if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
        let _ = io.close_io();
        Ok(Value::ONE)
    } else {
        Ok(Value::ZERO)
    }
}

fn io_sock_shutdown(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = args;
        set_os_errno(vm, 38);
        return Ok(Value::UNDEF);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let Some(io_id) = args.first().and_then(|&v| resolve_io_id_ext(vm, v)) else {
            return Ok(Value::UNDEF);
        };
        let how_i = args.get(1).map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(2);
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
                _ => Err(22),
            },
            _ => Err(9),
        };
        match res {
            Ok(()) => Ok(Value::ONE),
            Err(e) => {
                set_os_errno(vm, e);
                Ok(Value::UNDEF)
            }
        }
    }
}

fn io_sock_fileno(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(io_id) = args.first().and_then(|&v| resolve_io_id_ext(vm, v)) else {
        return Ok(Value::UNDEF);
    };
    let fd_opt = match vm.heap.get(io_id) {
        Some(HeapObj::Io(io)) => io.fileno(),
        _ => None,
    };
    match fd_opt {
        Some(fd) => Ok(Value::from_i48_unchecked(fd as i64)),
        None => Ok(Value::UNDEF),
    }
}

fn io_sock_blocking(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (vm, args);
        return Ok(Value::ONE);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let Some(io_id) = args.first().and_then(|&v| resolve_io_id_ext(vm, v)) else {
            return Ok(Value::UNDEF);
        };
        let nonblock = args
            .get(1)
            .map(|v| !v.is_truthy(&vm.heap))
            .unwrap_or(false);
        let fd_opt = match vm.heap.get(io_id) {
            Some(HeapObj::Io(io)) => io.fileno(),
            _ => None,
        };
        if let Some(fd) = fd_opt {
            let _ = vm.sysops.set_nonblock(fd, nonblock);
        }
        Ok(Value::ONE)
    }
}

#[cold]
#[inline(never)]
fn devel_peek_dump(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let raw_val = args.first().copied().unwrap_or(Value::UNDEF);
    let val = su_read_slot(vm, raw_val);
    let is_eval_err_zero = val == Value::ZERO
        && (raw_val.as_heap() == Some(vm.eval_err_cell)
            || vm.heap.cell_get(vm.eval_err_cell) == Value::ZERO);
    let mut out = String::new();
    if let Some(id) = val.as_ref_target(&vm.heap) {
        if let Some(HeapObj::Hash(h)) = vm.heap.get(id) {
            let iter_pos = vm.each_iters.get(&id.0).copied().unwrap_or(0);
            let riter = if iter_pos == 0 { -1isize } else { ((iter_pos - 1) % 8) as isize };
            let keys = h.len();
            out.push_str(&format!(
                "SV = IV(0x{:x}) at 0x{:x}\n  REFCNT = 1\n  FLAGS = (ROK)\n  RV = 0x{:x}\n  SV = PVHV(0x{:x}) at 0x{:x}\n    REFCNT = 1\n    FLAGS = (SHAREKEYS)\n    ARRAY = 0x{:x}\n    KEYS = {}\n    FILL = {}\n    MAX = 7\n    RITER = {}\n",
                id.0, id.0, id.0, id.0, id.0, id.0, keys, keys.min(8), riter
            ));
        } else {
            out.push_str(&format!("SV = RV(0x{:x}) at 0x{:x}\n  REFCNT = 1\n", id.0, id.0));
        }
    } else if is_eval_err_zero {
        out.push_str("SV = PV(0x0) at 0x0\n  REFCNT = 1\n  PV = \"\"\n");
    } else {
        out.push_str(&format!(
            "SV = PV(0x0) at 0x0\n  REFCNT = 1\n  PV = {:?}\n",
            val.to_perl_string(&vm.heap, &vm.interner)
        ));
    }
    let stderr_io = vm.get_std_io(SymId::STDERR);
    if let Some(io_id) = stderr_io {
        vm.write_to_handle(Some(Value::from_heap(io_id)), out.as_bytes())?;
    } else {
        vm.write_stderr(out.as_bytes())?;
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn file_temp_tempdir(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    for &a in &args {
        vm.require_untainted(a, "File::Temp::tempdir")?;
    }
    let dir = vm
        .sysops
        .create_temp_dir("perlrs_tmp")
        .map_err(|e| format!("File::Temp::tempdir failed: {}", e))?;
    let _ = vm.sysops.set_permissions(&dir, 0o700);
    let s = dir.to_string_lossy().into_owned();
    Ok(vm.heap.alloc_str(s))
}

#[cold]
#[inline(never)]
fn file_temp_tempfile(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    for &a in &args {
        vm.require_untainted(a, "File::Temp::tempfile")?;
    }
    let (path, f) = vm
        .sysops
        .create_temp_file("perlrs_tmpf")
        .map_err(|e| format!("File::Temp::tempfile failed: {}", e))?;
    let _ = vm.sysops.set_permissions(&path, 0o600);
    let pstr = path.to_string_lossy().into_owned();
    let io_id = vm.heap.alloc(HeapObj::Io(Box::new(IoObj::from_file(f, pstr.clone(), "+>".to_owned()))));
    let fh_val = Value::from_heap(io_id);
    if ctx == Context::List {
        let pv = vm.heap.alloc_str(pstr);
        vm.list_buf.clear();
        vm.list_buf.push(fh_val);
        vm.list_buf.push(pv);
        vm.list_written = true;
        Ok(Value::from_i48_unchecked(2))
    } else {
        Ok(fh_val)
    }
}

pub fn ensure_core_version_loaded(vm: &mut Vm) {
    run_embedded_module_source(
        vm,
        r#"
        package version::regex;
        our $STRICT_DECIMAL_VERSION = qr/(?:0|[1-9][0-9]*)(?:\.[0-9]+)?/;
        our $STRICT_DOTTED_DECIMAL_VERSION = qr/v(?:0|[1-9][0-9]*)(?:\.[0-9]{1,3}){2,}/;
        our $STRICT = qr/\A(?:$STRICT_DECIMAL_VERSION|$STRICT_DOTTED_DECIMAL_VERSION)\z/;
        our $LAX_DECIMAL_VERSION = qr/(?:[0-9]+(?:\.[0-9]*)?(?:_[0-9]+)?|\.[0-9]+(?:_[0-9]+)?)/;
        our $LAX_DOTTED_DECIMAL_VERSION = qr/(?:v[0-9]+(?:\.[0-9]+)*(?:_[0-9]+)?|[0-9]*(?:\.[0-9]+){2,}(?:_[0-9]+)?)/;
        our $LAX = qr/\A(?:undef|$LAX_DECIMAL_VERSION|$LAX_DOTTED_DECIMAL_VERSION)\z/;

        package version;
        use overload '""' => 'stringify', '0+' => 'numify', '<=>' => 'vcmp', 'cmp' => 'vcmp', 'bool' => 'boolean', fallback => 1;
        sub is_strict {
            my $v = @_ > 1 ? $_[1] : $_[0];
            return 0 unless defined $v;
            return ($v =~ /\A(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\z/
                 || $v =~ /\Av(?:0|[1-9][0-9]*)(?:\.[0-9]{1,3}){2,}\z/) ? 1 : 0;
        }
        sub is_lax {
            my $v = @_ > 1 ? $_[1] : $_[0];
            return 0 unless defined $v;
            return 1 if $v eq 'undef';
            return ($v =~ /\A[0-9]+(?:\.[0-9]*)?(?:_[0-9]+)?\z/
                 || $v =~ /\A\.[0-9]+(?:_[0-9]+)?\z/
                 || $v =~ /\Av[0-9]+(?:\.[0-9]+)*(?:_[0-9]+)?\z/
                 || $v =~ /\A[0-9]*(?:\.[0-9]+){2,}(?:_[0-9]+)?\z/) ? 1 : 0;
        }
        sub _validate_lax {
            my ($v) = @_;
            return '0' unless defined $v;
            return "$v" if ref($v) && eval { $v->isa('version') };
            my $s = "$v";
            return $s if is_lax($s);
            if (length($s) && $s =~ /[^\x20-\x7e]/) {
                return 'v' . join('.', map { ord($_) } split(//, $s));
            }
            if ($s =~ /\A[0-9]+\.[^0-9]/) {
                die "Invalid version format (fractional part required)\n";
            }
            if ($s =~ /\Av(?:\.|\z)/) {
                die "Invalid version format (dotted-decimal versions require at least three parts)\n";
            }
            if ($s =~ /\A(?:v?[0-9]+(?:\.[0-9]*)*_)/) {
                die "Invalid version format (underscore)\n";
            }
            die "Invalid version format (non-numeric data)\n";
        }
        sub _parts {
            my ($s) = @_;
            return (0, 0, 0) if !defined($s) || $s eq 'undef';
            $s =~ s/_//g;
            if ($s =~ /\Av([0-9]+(?:\.[0-9]+)*)\z/ || $s =~ /\A([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)*)\z/) {
                my @p = map { 0 + $_ } split(/\./, $1);
                push @p, 0 while @p < 3;
                return @p;
            }
            if ($s =~ /\A([0-9]*)(?:\.([0-9]*))?\z/) {
                my $maj = length($1) ? 0 + $1 : 0;
                my $frac = defined($2) ? $2 : '';
                my @p = ($maj);
                while (length($frac)) {
                    my $chunk = substr($frac, 0, 3, '');
                    $chunk .= '0' while length($chunk) < 3;
                    push @p, 0 + $chunk;
                }
                push @p, 0 while @p < 3;
                return @p;
            }
            return (0, 0, 0);
        }
        sub parse {
            my ($c, $v) = @_;
            my $s = _validate_lax($v);
            my $qv = ($s =~ /\Av/ || $s =~ /\..*\./) ? 1 : 0;
            bless { v => $s, qv => $qv, alpha => ($s =~ /_/ ? 1 : 0) }, ref($c) || $c;
        }
        sub new {
            my ($c, $v) = @_;
            my $s = _validate_lax($v);
            my $qv = ($s =~ /\Av/ || $s =~ /\..*\./) ? 1 : 0;
            bless { v => $s, qv => $qv, alpha => ($s =~ /_/ ? 1 : 0) }, ref($c) || $c;
        }
        sub declare {
            my ($c, $v) = @_;
            my $s = _validate_lax($v);
            $s = "v$s" unless $s =~ /\Av/ || $s eq 'undef';
            bless { v => $s, qv => 1, alpha => ($s =~ /_/ ? 1 : 0) }, ref($c) || $c;
        }
        sub qv {
            my $v = @_ > 1 ? $_[1] : $_[0];
            my $s = _validate_lax($v);
            $s = "v$s" unless $s =~ /\Av/ || $s eq 'undef';
            bless { v => $s, qv => 1, alpha => ($s =~ /_/ ? 1 : 0) }, 'version';
        }
        sub is_qv { $_[0]->{qv} ? 1 : '' }
        sub is_alpha { $_[0]->{alpha} ? 1 : '' }
        sub normal { 'v' . join('.', _parts($_[0]->{v})) }
        sub numify {
            my $v = $_[0]->{v};
            return 0 if !defined($v) || $v eq 'undef';
            if ($v =~ /\Av/ || $v =~ /\..*\./) {
                my @p = _parts($v);
                my $maj = shift @p;
                return sprintf('%d.%s', $maj, join('', map { sprintf('%03d', $_) } @p));
            }
            $v =~ s/_//g;
            return $v;
        }
        sub stringify { $_[0]->{v} }
        sub boolean { my @p = _parts($_[0]->{v}); for (@p) { return 1 if $_ != 0 } return '' }
        sub vcmp {
            my ($a, $b, $swap) = @_;
            my $av = ref($a) && eval { $a->isa('version') } ? $a->{v} : _validate_lax($a);
            my $bv = ref($b) && eval { $b->isa('version') } ? $b->{v} : _validate_lax($b);
            my @pa = _parts($av);
            my @pb = _parts($bv);
            my $n = @pa > @pb ? @pa : @pb;
            my $cmp = 0;
            for (my $i = 0; $i < $n; $i++) {
                $cmp = ($pa[$i] // 0) <=> ($pb[$i] // 0);
                last if $cmp;
            }
            return $swap ? -$cmp : $cmp;
        }
        1;
        "#,
        "<version.pm>",
        SymId::MAIN,
    );
}

pub fn ensure_perlio_layer_nowarnings(vm: &mut Vm) {
    let p = vm.interner.intern("PerlIO::Layer");
    let s = vm.interner.intern("NoWarnings");
    if vm.find_sub_in_pkg(p, s).is_none() {
        register_native(vm, p, "NoWarnings", perlio_layer_nowarnings, false);
    }
    let perlio_pkg = vm.interner.intern("PerlIO");
    register_native_if_absent(vm, perlio_pkg, "get_layers", perlio_get_layers, false);
}

#[cold]
#[inline(never)]
fn perlio_layer_nowarnings(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn pragma_open_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() <= 1 {
        return Err(vm.err_at("open: needs explicit list of PerlIO layers"));
    }
    let mut i = 1usize;
    let mut set_std = false;
    let mut in_layer: Option<String> = None;
    let mut out_layer: Option<String> = None;
    let normalize_open_layers = |raw: &str| -> String {
        // Mirror Perl 5.34 `open.pm` `/\s+/` splitting (including ASCII vertical tab `\x0b`).
        raw.split(|c: char| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'))
            .filter(|s| !s.is_empty())
            .map(|l| format!(":{}", l.strip_prefix(':').unwrap_or(l)))
            .collect::<Vec<_>>()
            .join(" ")
    };
    while i < args.len() {
        let key = args[i].to_perl_string(&vm.heap, &vm.interner).into_owned();
        if key == ":std" {
            set_std = true;
            i += 1;
        } else if matches!(key.as_str(), "IN" | "OUT" | "IO") {
            if i + 1 < args.len() {
                let raw_val = args[i + 1].to_perl_string(&vm.heap, &vm.interner).into_owned();
                let val = normalize_open_layers(&raw_val);
                if key == "IN" || key == "IO" {
                    vm.set_live_hint_str_checked("open<", Some(&val))?;
                    in_layer = Some(val.clone());
                }
                if key == "OUT" || key == "IO" {
                    vm.set_live_hint_str_checked("open>", Some(&val))?;
                    out_layer = Some(val);
                }
                i += 2;
            } else {
                i += 1;
            }
        } else {
            // Mirror Perl 5.34 `open.pm`: `/^:?(utf8|locale|encoding\(.+\))$/` allows at most
            // one trailing `\n` (`$` without `/s`) and no internal newlines inside `encoding(...)`.
            let trimmed_nl = key.strip_suffix('\n').unwrap_or(&key);
            let bare = trimmed_nl.strip_prefix(':').unwrap_or(trimmed_nl);
            let is_implicit_io = bare == "utf8"
                || bare == "locale"
                || (bare.starts_with("encoding(")
                    && bare.ends_with(')')
                    && bare.len() > 10
                    && !bare.contains('\n'));
            if is_implicit_io {
                let layer = normalize_open_layers(&format!(":{}", bare));
                vm.set_live_hint_str_checked("open<", Some(&layer))?;
                vm.set_live_hint_str_checked("open>", Some(&layer))?;
                in_layer = Some(layer.clone());
                out_layer = Some(layer);
                i += 1;
            } else {
                return Err(vm.err_at(&format!(
                    "Unknown PerlIO layer class '{}' (need IN, OUT or IO)",
                    key
                )));
            }
        }
    }
    if set_std {
        let check_std_layer = |vm: &mut Vm, layer_spec: &str| -> VmResult<bool> {
            for p in crate::gc::split_perlio_layers(layer_spec) {
                if p.is_empty() {
                    continue;
                }
                if p.eq_ignore_ascii_case("mmap") {
                    require_module(vm, "PerlIO")?;
                    if let Err(e) = require_module(vm, "PerlIO::mmap") {
                        if e.starts_with("Can't locate ") || e.starts_with("Attempt to reload ") {
                            let w = format!("Unknown PerlIO layer \"{}\" at {} line {}.\n", p, vm.current_file(), vm.current_line());
                            let _ = vm.emit_runtime_warning(w);
                            return Ok(false);
                        }
                        return Err(e);
                    }
                } else if p.eq_ignore_ascii_case("scalar") {
                    require_module(vm, "PerlIO")?;
                    if let Err(e) = require_module(vm, "PerlIO::scalar") {
                        if e.starts_with("Can't locate ") || e.starts_with("Attempt to reload ") {
                            let w = format!("Unknown PerlIO layer \"{}\" at {} line {}.\n", p, vm.current_file(), vm.current_line());
                            let _ = vm.emit_runtime_warning(w);
                            return Ok(false);
                        }
                        return Err(e);
                    }
                } else if let Some(rest) = p.strip_prefix("encoding(") {
                    if let Some(close_idx) = rest.find(')') {
                        require_module(vm, "PerlIO")?;
                        if let Err(e) = require_module(vm, "PerlIO::encoding") {
                            if e.starts_with("Can't locate ") || e.starts_with("Attempt to reload ") {
                                let w = format!("Unknown PerlIO layer \"encoding\" at {} line {}.\n", vm.current_file(), vm.current_line());
                                let _ = vm.emit_runtime_warning(w);
                                return Ok(false);
                            }
                            return Err(e);
                        }
                        if let Err(e) = require_module(vm, "Encode") {
                            if e.starts_with("Can't locate ") || e.starts_with("Attempt to reload ") {
                                let w = format!("Unknown PerlIO layer \"encoding\" at {} line {}.\n", vm.current_file(), vm.current_line());
                                let _ = vm.emit_runtime_warning(w);
                                return Ok(false);
                            }
                            return Err(e);
                        }
                        let raw_enc = &rest[..close_idx];
                        if !crate::gc::is_known_perlio_encoding(raw_enc) {
                            return Err(vm.err_at(&format!(
                                "Cannot find encoding \"{}\"",
                                raw_enc
                            )));
                        }
                        ensure_perlio_layer_nowarnings(vm);
                        let trailing = &rest[close_idx + 1..];
                        if !trailing.is_empty() {
                            let w = format!("Unknown PerlIO layer \"{}\" at {} line {}.\n", trailing.trim(), vm.current_file(), vm.current_line());
                            let _ = vm.emit_runtime_warning(w);
                            return Ok(false);
                        }
                    } else {
                        let w = format!("Unknown PerlIO layer \"{}\" at {} line {}.\n", p, vm.current_file(), vm.current_line());
                        let _ = vm.emit_runtime_warning(w);
                        return Ok(false);
                    }
                } else if let Some(rest) = p.strip_prefix("via(") {
                    if let Some(close_idx) = rest.find(')') {
                        require_module(vm, "PerlIO")?;
                        if let Err(e) = require_module(vm, "PerlIO::via") {
                            if e.starts_with("Can't locate ") || e.starts_with("Attempt to reload ") {
                                let w = format!("Unknown PerlIO layer \"via\" at {} line {}.\n", vm.current_file(), vm.current_line());
                                let _ = vm.emit_runtime_warning(w);
                                return Ok(false);
                            }
                            return Err(e);
                        }
                        let trailing = &rest[close_idx + 1..];
                        if !trailing.is_empty() {
                            let w = format!("Unknown PerlIO layer \"{}\" at {} line {}.\n", trailing.trim(), vm.current_file(), vm.current_line());
                            let _ = vm.emit_runtime_warning(w);
                            return Ok(false);
                        }
                        let via_pkg = rest[..close_idx].trim();
                        if via_pkg.is_empty() {
                            let w = format!("Cannot find package '' at {} line {}.\n", vm.current_file(), vm.current_line());
                            let _ = vm.emit_runtime_warning(w);
                            return Ok(false);
                        }
                        let full_pkg = format!("PerlIO::via::{}", via_pkg);
                        let has_pushed = |vm: &mut Vm| -> bool {
                            let pushed_sym = vm.interner.intern("PUSHED");
                            for pkg_name in [full_pkg.as_str(), via_pkg] {
                                let pkg_sym = vm.interner.intern(pkg_name);
                                let mro = vm.linear_isa(pkg_sym);
                                if mro.iter().any(|&pm| vm.find_sub_in_pkg(pm, pushed_sym).is_some()) {
                                    return true;
                                }
                            }
                            false
                        };
                        if !has_pushed(vm) {
                            if let Err(e1) = require_module(vm, &full_pkg) {
                                if !e1.starts_with("Can't locate ") && !e1.starts_with("Attempt to reload ") {
                                    return Err(e1);
                                }
                            }
                            if !has_pushed(vm) {
                                if let Err(e2) = require_module(vm, via_pkg) {
                                    if !e2.starts_with("Can't locate ") && !e2.starts_with("Attempt to reload ") {
                                        return Err(e2);
                                    }
                                }
                            }
                            if !has_pushed(vm) {
                                let w = format!("Cannot find package '{}' at {} line {}.\n", via_pkg, vm.current_file(), vm.current_line());
                                let _ = vm.emit_runtime_warning(w);
                                return Ok(false);
                            }
                        }
                    } else {
                        let w = format!("Unknown PerlIO layer \"{}\" at {} line {}.\n", p, vm.current_file(), vm.current_line());
                        let _ = vm.emit_runtime_warning(w);
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        };
        if let Some(ref l) = in_layer.or_else(|| vm.get_live_hint_str("open<")) {
            if check_std_layer(vm, l)? {
                let sym = vm.interner.intern("STDIN");
                if let Some(id) = vm.get_std_io(sym) {
                    if let Some(HeapObj::Io(io)) = vm.heap.get_mut(id) {
                        let _ = io.binmode_layer(l);
                    }
                }
            }
        }
        if let Some(ref l) = out_layer.or_else(|| vm.get_live_hint_str("open>")) {
            if check_std_layer(vm, l)? {
                for name in ["STDOUT", "STDERR"] {
                    let sym = vm.interner.intern(name);
                    if let Some(id) = vm.get_std_io(sym) {
                        if let Some(HeapObj::Io(io)) = vm.heap.get_mut(id) {
                            let _ = io.binmode_layer(l);
                        }
                    }
                }
            }
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn pragma_open_unimport(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    vm.set_live_hint_str_checked("open<", None)?;
    vm.set_live_hint_str_checked("open>", None)?;
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn perlio_get_layers(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let mut details = false;
    let mut i = 1usize;
    while i + 1 < args.len() {
        let k = args[i].to_perl_string(&vm.heap, &vm.interner);
        if k == "details" {
            details = args[i + 1].is_truthy(&vm.heap);
        }
        i += 2;
    }
    let io_id = if let Some(&v0) = args.first() {
        let deref_val = if let Some(tid) = v0.as_ref_target(&vm.heap) {
            if matches!(vm.heap.get(tid), Some(HeapObj::ScalarCell(_))) {
                let inner = vm.read_cell_maybe_tied(tid)?;
                Some(inner)
            } else {
                None
            }
        } else {
            None
        };
        let target_v = deref_val.unwrap_or(v0);
        let id = resolve_io_id_ext(vm, target_v).or_else(|| {
            if target_v.is_inline_int() || target_v.is_float() {
                let name_s = target_v.to_perl_string(&vm.heap, &vm.interner).into_owned();
                let sv = vm.heap.alloc_str(name_s);
                let found = resolve_io_id_ext(vm, sv);
                vm.heap.release(sv);
                found
            } else {
                None
            }
        });
        if let Some(dv) = deref_val {
            vm.heap.release(dv);
        }
        id
    } else {
        None
    };

    let raw_layers: Vec<(String, Option<String>, u32)> = match io_id {
        Some(id) => match vm.heap.get(id) {
            Some(HeapObj::Io(io)) => {
                if io.layers.is_empty() {
                    IoObj::default_layers()
                } else {
                    io.layers.clone()
                }
            }
            _ => IoObj::default_layers(),
        },
        None => Vec::new(),
    };

    if details {
        let mut items: Vec<Value> = Vec::with_capacity(raw_layers.len() * 3);
        for (name, arg, flags) in &raw_layers {
            items.push(vm.heap.alloc_str(name.clone()));
            match arg {
                Some(a) => items.push(vm.heap.alloc_str(a.clone())),
                None => items.push(Value::UNDEF),
            }
            items.push(Value::from_i48_unchecked(*flags as i64));
        }
        let n = items.len();
        if ctx == Context::List {
            vm.list_buf.clear();
            vm.list_buf.extend(items);
            vm.list_written = true;
        } else {
            for v in items {
                vm.heap.release(v);
            }
        }
        Ok(Value::from_i48_unchecked(n as i64))
    } else {
        let mut names: Vec<String> = Vec::with_capacity(raw_layers.len() + 2);
        for (name, arg, flags) in &raw_layers {
            if let Some(a) = arg {
                names.push(format!("{}({})", name, a));
            } else {
                names.push(name.clone());
            }
            if (*flags & IoObj::PERLIO_F_UTF8) != 0 {
                names.push("utf8".to_owned());
            }
        }
        let n = names.len();
        if ctx == Context::List {
            vm.list_buf.clear();
            for l in &names {
                let sv = vm.heap.alloc_str_slice(l);
                vm.list_buf.push(sv);
            }
            vm.list_written = true;
        }
        Ok(Value::from_i48_unchecked(n as i64))
    }
}

fn tm_skip(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let why = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let count = args.get(1).map(|v| v.to_i64(&vm.heap)).unwrap_or(1).max(0);
    for _ in 0..count {
        vm.tap_count += 1;
        let line = format!("ok {} # skip {}\n", vm.tap_count, why);
        vm.write_to_handle(None, line.as_bytes())?;
    }
    Ok(Value::ONE)
}

fn tm_can_ok(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&inv) = args.first() else {
        return tm_emit(vm, false, "can_ok");
    };
    let pkg_opt = if let Some(tid) = inv.as_blessable_or_target(&vm.heap) {
        vm.heap.blessed(tid)
    } else {
        let s = inv.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if s.is_empty() { None } else { Some(vm.interner.intern(&s)) }
    };
    let mut ok = pkg_opt.is_some();
    if let Some(pkg) = pkg_opt {
        let mro = vm.linear_isa(pkg);
        for m in args.iter().skip(1) {
            let ms = m.to_perl_string(&vm.heap, &vm.interner).into_owned();
            let msym = vm.interner.intern(&ms);
            if !mro.iter().any(|&c| vm.find_sub_in_pkg(c, msym).is_some()) {
                ok = false;
                break;
            }
        }
    }
    tm_emit(vm, ok, "can_ok")
}

fn tm_isa_ok(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let obj = args.first().copied().unwrap_or(Value::UNDEF);
    let cls = args
        .get(1)
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let ok = if let Some(tid) = obj.as_blessable_or_target(&vm.heap) {
        if let Some(pkg) = vm.heap.blessed(tid) {
            let target_sym = vm.interner.intern(&cls);
            vm.linear_isa(pkg).contains(&target_sym)
        } else {
            vm.heap.reftype_str(tid) == cls
        }
    } else {
        let s = obj.to_perl_string(&vm.heap, &vm.interner).into_owned();
        let pkg = vm.interner.intern(&s);
        let target_sym = vm.interner.intern(&cls);
        vm.linear_isa(pkg).contains(&target_sym)
    };
    tm_emit(vm, ok, &format!("isa '{}'", cls))
}

fn tm_require_ok(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let m = match args.first() {
        Some(&a0) => vm.require_untainted_str(a0, "dependency in eval")?,
        None => String::new(),
    };
    let caller = vm.caller_package();
    let ok = match load_module(vm, &m, false, None, caller) {
        Ok(()) => true,
        Err(e) if e.starts_with("Insecure ") => return Err(e),
        Err(_) => false,
    };
    tm_emit(vm, ok, &format!("require '{}'", m))
}

fn tm_use_ok(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let m = match args.first() {
        Some(&a0) => vm.require_untainted_str(a0, "dependency in eval")?,
        None => String::new(),
    };
    let caller = vm.caller_package();
    let imp = if args.len() > 1 { Some(args[1..].to_vec()) } else { None };
    let ok = match load_module(vm, &m, false, imp, caller) {
        Ok(()) => true,
        Err(e) if e.starts_with("Insecure ") => return Err(e),
        Err(_) => false,
    };
    tm_emit(vm, ok, &format!("use '{}'", m))
}

fn tm_eq_array(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let a = args.first().copied().unwrap_or(Value::UNDEF);
    let b = args.get(1).copied().unwrap_or(Value::UNDEF);
    Ok(Value::from_bool(deep_eq(vm, a, b)?))
}

fn tm_eq_hash(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let a = args.first().copied().unwrap_or(Value::UNDEF);
    let b = args.get(1).copied().unwrap_or(Value::UNDEF);
    Ok(Value::from_bool(deep_eq(vm, a, b)?))
}

fn tm_eq_set(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let a = args.first().copied().unwrap_or(Value::UNDEF);
    let b = args.get(1).copied().unwrap_or(Value::UNDEF);
    let get_sorted = |v: Value| -> Option<Vec<String>> {
        let tid = v.as_ref_target(&vm.heap)?;
        match vm.heap.get(tid) {
            Some(HeapObj::Array(arr)) => {
                let mut items: Vec<String> = arr
                    .iter()
                    .map(|x| x.to_perl_string(&vm.heap, &vm.interner).into_owned())
                    .collect();
                items.sort();
                Some(items)
            }
            _ => None,
        }
    };
    let ok = match (get_sorted(a), get_sorted(b)) {
        (Some(sa), Some(sb)) => sa == sb,
        _ => false,
    };
    Ok(Value::from_bool(ok))
}

#[cold]
#[inline(never)]
fn encode_decode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let enc = if let Some(&v) = args.first() {
        stdlib_val_to_string(vm, v)?.to_ascii_lowercase()
    } else {
        String::new()
    };
    let Some(&val) = args.get(1) else {
        return Ok(Value::UNDEF);
    };
    if !val.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    let s = stdlib_val_to_string(vm, val)?;
    let out = if enc == "utf-8" || enc == "utf8" || enc == "utf-8-strict" {
        if s.chars().all(|c| (c as u32) <= 0xFF) {
            let bytes: Vec<u8> = s.chars().map(|c| c as u8).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        } else {
            s
        }
    } else {
        s
    };
    let sid = vm.heap.alloc(HeapObj::Str(out));
    if let Some(slot) = vm.heap.slot_mut(sid) {
        slot.header.ascii_state = 2;
    }
    let rv = Value::from_heap(sid);
    mark_utf8_str_val(vm, rv);
    Ok(rv)
}

#[cold]
#[inline(never)]
fn encode_encode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let enc = if let Some(&v) = args.first() {
        stdlib_val_to_string(vm, v)?.to_ascii_lowercase()
    } else {
        String::new()
    };
    let Some(&val) = args.get(1) else {
        return Ok(Value::UNDEF);
    };
    if !val.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    let s = stdlib_val_to_string(vm, val)?;
    let out = if enc == "utf-8" || enc == "utf8" || enc == "utf-8-strict" {
        s.as_bytes().iter().map(|&b| b as char).collect()
    } else {
        s
    };
    Ok(vm.heap.alloc_str(out))
}

fn encode_decode_utf8(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let mut a = vec![vm.heap.alloc_str_slice("UTF-8")];
    if let Some(&v) = args.first() {
        a.push(v);
    }
    let res = encode_decode(vm, a.clone(), ctx);
    vm.heap.release(a[0]);
    res
}

fn encode_encode_utf8(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let mut a = vec![vm.heap.alloc_str_slice("UTF-8")];
    if let Some(&v) = args.first() {
        a.push(v);
    }
    let res = encode_encode(vm, a.clone(), ctx);
    vm.heap.release(a[0]);
    res
}

fn encode_is_utf8(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    Ok(Value::from_bool(is_utf8_flagged(vm, v)))
}

#[cold]
#[inline(never)]
pub(crate) fn format_cant_locate_error(vm: &Vm, inc_key: &str) -> String {
    let mut inc_list = String::new();
    if let Some(inc_id) = vm.get_global_array_opt(SymId::MAIN, SymId::INC) {
        if let Some(HeapObj::Array(arr)) = vm.heap.get(inc_id) {
            for (idx, v) in arr.iter().enumerate() {
                if idx > 0 {
                    inc_list.push(' ');
                }
                inc_list.push_str(&v.to_perl_string(&vm.heap, &vm.interner));
            }
        }
    }
    let hint = if let Some(stem) = inc_key.strip_suffix(".pm") {
        let parts: Vec<&str> = stem.split('/').collect();
        let valid_mod = !parts.is_empty()
            && parts.iter().all(|seg| {
                let mut chs = seg.chars();
                match chs.next() {
                    Some(c) if c == '_' || c.is_alphabetic() => {
                        chs.all(|c2| c2 == '_' || c2.is_alphanumeric())
                    }
                    _ => false,
                }
            })
            || (parts.len() > 1
                && parts[0].chars().next().is_some_and(|c| c == '_' || c.is_alphabetic())
                && parts[0].chars().all(|c| c == '_' || c.is_alphanumeric())
                && parts[1..].iter().all(|seg| {
                    !seg.is_empty() && seg.chars().all(|c| c == '_' || c.is_alphanumeric())
                }));
        if valid_mod {
            format!(" (you may need to install the {} module)", parts.join("::"))
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    format!(
        "Can't locate {} in @INC{} (@INC contains: {}) at {} line {}.\n",
        inc_key,
        hint,
        inc_list,
        vm.current_file(),
        vm.current_line()
    )
}

#[cold]
#[inline(never)]
fn hash_util_bucket_ratio(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(vm.heap.alloc_str("0".to_owned()));
    };
    let hid = v.as_ref_target(&vm.heap).or_else(|| v.as_heap());
    if let Some(id) = hid {
        if let Some(HeapObj::Hash(m)) = vm.heap.get(id) {
            let (used, total) = m.bucket_stats();
            if total == 0 {
                return Ok(vm.heap.alloc_str("0".to_owned()));
            }
            return Ok(vm.heap.alloc_str(format!("{}/{}", used, total)));
        }
    }
    Ok(vm.heap.alloc_str("0".to_owned()))
}

#[cold]
#[inline(never)]
fn hash_util_num_buckets(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::ZERO);
    };
    let hid = v.as_ref_target(&vm.heap).or_else(|| v.as_heap());
    if let Some(id) = hid {
        if let Some(HeapObj::Hash(m)) = vm.heap.get(id) {
            let (_, total) = m.bucket_stats();
            return Ok(Value::from_i48_unchecked(total as i64));
        }
    }
    Ok(Value::ZERO)
}

#[cold]
#[inline(never)]
fn hash_util_used_buckets(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::ZERO);
    };
    let hid = v.as_ref_target(&vm.heap).or_else(|| v.as_heap());
    if let Some(id) = hid {
        if let Some(HeapObj::Hash(m)) = vm.heap.get(id) {
            let (used, _) = m.bucket_stats();
            return Ok(Value::from_i48_unchecked(used as i64));
        }
    }
    Ok(Value::ZERO)
}

#[cold]
#[inline(never)]
fn hash_util_bucket_info(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::ZERO);
    };
    let hid = v.as_ref_target(&vm.heap).or_else(|| v.as_heap());
    let (keys, used, total) = if let Some(id) = hid {
        if let Some(HeapObj::Hash(m)) = vm.heap.get(id) {
            let (u, t) = m.bucket_stats();
            (m.len(), u, t)
        } else {
            (0, 0, 0)
        }
    } else {
        (0, 0, 0)
    };
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.push(Value::from_i48_unchecked(keys as i64));
        vm.list_buf.push(Value::from_i48_unchecked(total as i64));
        vm.list_buf.push(Value::from_i48_unchecked(used as i64));
        vm.list_written = true;
        return Ok(Value::from_i48_unchecked(3));
    }
    Ok(Value::from_i48_unchecked(total as i64))
}

#[cold]
#[inline(never)]
fn hash_util_require_hash_id(vm: &Vm, v: Value) -> VmResult<GcId> {
    if let Some(hid) = v.as_ref_target(&vm.heap).or_else(|| v.as_heap()) {
        if matches!(vm.heap.get(hid), Some(HeapObj::Hash(_))) {
            return Ok(hid);
        }
    }
    if !v.is_defined(&vm.heap) {
        return Err(vm.err_at("Can't use an undefined value as a HASH reference"));
    }
    if v.as_ref_target(&vm.heap).is_some() {
        return Err(vm.err_at("Not a HASH reference"));
    }
    let s = v.to_perl_string(&vm.heap, &vm.interner);
    Err(vm.err_at(&format!(
        "Can't use string (\"{}\") as a HASH ref while \"strict refs\" in use",
        s
    )))
}

#[cold]
#[inline(never)]
fn hash_util_live_keys(vm: &mut Vm, hid: GcId) -> Vec<String> {
    if let Some(pkg) = vm.stash_hash_pkg(hid) {
        vm.sync_stash_hash(pkg, hid);
    }
    if let Some(sid) = shared_id_of_gc_id(vm, hid) {
        if let Some(slot) = vm_thread_runtime_opt(vm).and_then(|rt| rt.shared_store.get_slot(sid)) {
            let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
            if let SharedSlotData::Hash(ref m) = *d {
                return m.keys().cloned().collect();
            }
        }
    }
    match vm.heap.get(hid) {
        Some(HeapObj::Hash(hm)) => hm.keys_vec(),
        _ => Vec::new(),
    }
}

#[cold]
#[inline(never)]
fn hash_util_contains_key(vm: &mut Vm, hid: GcId, key: &str) -> bool {
    if let Some(pkg) = vm.stash_hash_pkg(hid) {
        vm.sync_stash_hash(pkg, hid);
    }
    if let Some(ex) = shared_hash_contains_key(vm, hid, key) {
        return ex;
    }
    match vm.heap.get(hid) {
        Some(HeapObj::Hash(hm)) => hm.contains_key(key),
        _ => false,
    }
}

fn hash_util_lock_keys_impl(vm: &mut Vm, args: Vec<Value>, plus: bool) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let hid = hash_util_require_hash_id(vm, v)?;
    if vm.is_readonly(hid) || vm.is_named_capture_hash(hid) || shared_is_readonly(vm, hid) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let existing = hash_util_live_keys(vm, hid);
    let existing_set: HashSet<&str> = existing.iter().map(|s| s.as_str()).collect();
    let gen = vm.heap.gen_of(hid);
    let cur_restricted = vm
        .restricted_hashes
        .get(&(hid, gen))
        .cloned()
        .or_else(|| shared_get_restricted_keys(vm, hid));
    let mut allowed: HashSet<String> = HashSet::default();
    if args.len() > 1 {
        if let Some(ref cur_allowed) = cur_restricted {
            for &kv in &args[1..] {
                let ks = kv.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if !existing_set.contains(ks.as_str()) {
                    if !cur_allowed.contains(&ks) {
                        return Err(vm.err_at(&format!(
                            "Attempt to access disallowed key '{}' in a restricted hash",
                            ks
                        )));
                    }
                    return Err(vm.err_at("Modification of a read-only value attempted"));
                }
            }
        }
        if plus {
            for k in existing {
                allowed.insert(k);
            }
            for &kv in &args[1..] {
                allowed.insert(kv.to_perl_string(&vm.heap, &vm.interner).into_owned());
            }
        } else {
            for &kv in &args[1..] {
                allowed.insert(kv.to_perl_string(&vm.heap, &vm.interner).into_owned());
            }
            for k in &existing {
                if !allowed.contains(k) {
                    return Err(vm.err_at(&format!(
                        "Hash has key '{}' which is not in the new key set",
                        k
                    )));
                }
            }
        }
    } else {
        for k in existing {
            allowed.insert(k);
        }
    }
    let shared_allowed = allowed.clone();
    vm.set_restricted_hash_keys(hid, gen, allowed)?;
    shared_set_restricted_keys(vm, hid, Some(shared_allowed));
    vm.heap.retain(v);
    Ok(v)
}

#[cold]
#[inline(never)]
fn hash_util_lock_keys(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    hash_util_lock_keys_impl(vm, args, false)
}

#[cold]
#[inline(never)]
fn hash_util_lock_keys_plus(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    hash_util_lock_keys_impl(vm, args, true)
}

#[cold]
#[inline(never)]
fn hash_util_unlock_keys(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let hid = hash_util_require_hash_id(vm, v)?;
    let gen = vm.heap.gen_of(hid);
    vm.unlock_restricted_hash_keys(hid, gen);
    shared_set_restricted_keys(vm, hid, None);
    vm.heap.retain(v);
    Ok(v)
}

#[cold]
#[inline(never)]
fn hash_util_lock_one_hash(vm: &mut Vm, hid: GcId, lock: bool) -> VmResult<()> {
    if !matches!(vm.heap.get(hid), Some(HeapObj::Hash(_))) {
        return Ok(());
    }
    let keys = hash_util_live_keys(vm, hid);
    let gen = vm.heap.gen_of(hid);
    if lock {
        let mut allowed: HashSet<String> = HashSet::default();
        for k in &keys {
            allowed.insert(k.clone());
        }
        let shared_allowed = allowed.clone();
        let shared_ro_keys = allowed.clone();
        vm.set_restricted_hash_keys(hid, gen, allowed)?;
        for k in keys {
            vm.insert_readonly_hash_key(hid, gen, k)?;
        }
        shared_set_hash_lock_state(vm, hid, Some(shared_allowed), shared_ro_keys);
    } else {
        vm.unlock_restricted_hash_keys(hid, gen);
        vm.clear_readonly_hash_keys_for_hash(hid);
        shared_set_hash_lock_state(vm, hid, None, HashSet::default());
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn hash_util_lock_hash_impl(vm: &mut Vm, args: Vec<Value>, lock: bool) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let hid = hash_util_require_hash_id(vm, v)?;
    hash_util_lock_one_hash(vm, hid, lock)?;
    vm.heap.retain(v);
    Ok(v)
}

#[cold]
#[inline(never)]
fn hash_util_lock_hash(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    hash_util_lock_hash_impl(vm, args, true)
}

#[cold]
#[inline(never)]
fn hash_util_unlock_hash(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    hash_util_lock_hash_impl(vm, args, false)
}

#[cold]
#[inline(never)]
fn hash_util_lock_shared_slot_recurse(vm: &Vm, root_sid: SharedId, lock: bool) {
    let Some(rt) = vm_thread_runtime_opt(vm) else {
        return;
    };
    let mut visited: HashSet<SharedId> = HashSet::default();
    let mut stack = vec![root_sid];
    while let Some(sid) = stack.pop() {
        if !visited.insert(sid) {
            continue;
        }
        let Some(slot) = rt.shared_store.get_slot(sid) else {
            continue;
        };
        let (keys, child_sids) = {
            let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
            match &*d {
                SharedSlotData::Hash(m) => {
                    let mut ks = HashSet::default();
                    let mut cs = Vec::new();
                    for (k, v) in m {
                        ks.insert(k.clone());
                        if let SharedVal::Ref(cid) = v {
                            cs.push(*cid);
                        }
                    }
                    (Some(ks), cs)
                }
                _ => (None, Vec::new()),
            }
        };
        if let Some(ks) = keys {
            if lock {
                *slot.hash_restricted.lock().unwrap_or_else(|e| e.into_inner()) = Some(ks.clone());
                *slot.hash_readonly_keys.lock().unwrap_or_else(|e| e.into_inner()) = ks;
            } else {
                *slot.hash_restricted.lock().unwrap_or_else(|e| e.into_inner()) = None;
                slot.hash_readonly_keys.lock().unwrap_or_else(|e| e.into_inner()).clear();
            }
            for csid in child_sids {
                if !visited.contains(&csid) {
                    stack.push(csid);
                }
            }
        }
    }
}

#[cold]
#[inline(never)]
fn hash_util_lock_hash_recurse_impl(vm: &mut Vm, args: Vec<Value>, lock: bool) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let root_hid = hash_util_require_hash_id(vm, v)?;
    let mut visited: HashSet<GcId> = HashSet::default();
    let mut stack: Vec<GcId> = vec![root_hid];
    while let Some(hid) = stack.pop() {
        if !visited.insert(hid) {
            continue;
        }
        let child_vals: Vec<Value> = match vm.heap.get(hid) {
            Some(HeapObj::Hash(hm)) => hm.values_vec(),
            _ => continue,
        };
        hash_util_lock_one_hash(vm, hid, lock)?;
        if let Some(sid) = shared_id_of_gc_id(vm, hid) {
            hash_util_lock_shared_slot_recurse(vm, sid, lock);
        }
        for cv in child_vals {
            let eff = cv.deref_cell(&vm.heap);
            if let Some(tid) = eff.as_ref_target(&vm.heap) {
                if matches!(vm.heap.get(tid), Some(HeapObj::Hash(_))) && !visited.contains(&tid) {
                    stack.push(tid);
                }
            }
        }
    }
    vm.heap.retain(v);
    Ok(v)
}

#[cold]
#[inline(never)]
fn hash_util_lock_hash_recurse(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    hash_util_lock_hash_recurse_impl(vm, args, true)
}

#[cold]
#[inline(never)]
fn hash_util_unlock_hash_recurse(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    hash_util_lock_hash_recurse_impl(vm, args, false)
}

#[cold]
#[inline(never)]
fn hash_util_lock_value_impl(vm: &mut Vm, args: Vec<Value>, lock: bool) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let kv = args.get(1).copied().unwrap_or(Value::UNDEF);
    let hid = hash_util_require_hash_id(vm, v)?;
    if vm.is_readonly(hid) || vm.is_named_capture_hash(hid) || shared_is_readonly(vm, hid) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let k = kv.to_perl_string(&vm.heap, &vm.interner).into_owned();
    let gen = vm.heap.gen_of(hid);
    let key_exists = hash_util_contains_key(vm, hid, &k);
    if let Some(allowed) = vm.restricted_hashes.get(&(hid, gen)) {
        if !allowed.contains(&k) {
            return Err(vm.err_at(&format!(
                "Attempt to access disallowed key '{}' in a restricted hash",
                k
            )));
        }
    }
    shared_check_hash_read_allowed(vm, hid, &k)?;
    if lock && !key_exists {
        if let Some(sid) = shared_id_of_gc_id(vm, hid) {
            if let Some(slot) = vm_thread_runtime_opt(vm).and_then(|rt| rt.shared_store.get_slot(sid)) {
                let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
                if let SharedSlotData::Hash(ref mut m) = *d {
                    m.entry(k.clone()).or_insert(SharedVal::Undef);
                }
            }
        } else if let Some(HeapObj::Hash(hm)) = vm.heap.get_mut(hid) {
            hm.insert(k.clone(), Value::UNDEF);
        }
    }
    if lock {
        vm.insert_readonly_hash_key(hid, gen, k.clone())?;
    } else {
        vm.remove_readonly_hash_key(hid, gen, k.clone());
    }
    shared_sync_hash_readonly_key(vm, hid, &k, lock);
    vm.heap.retain(v);
    Ok(v)
}

#[cold]
#[inline(never)]
fn hash_util_lock_value(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    hash_util_lock_value_impl(vm, args, true)
}

#[cold]
#[inline(never)]
fn hash_util_unlock_value(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    hash_util_lock_value_impl(vm, args, false)
}

#[cold]
#[inline(never)]
fn hash_util_hash_locked(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let hid = hash_util_require_hash_id(vm, v)?;
    let locked = vm.is_hash_restricted(hid)
        || vm.is_readonly(hid)
        || shared_is_hash_locked(vm, hid)
        || shared_is_readonly(vm, hid);
    Ok(if locked { Value::ONE } else { Value::FALSE })
}

#[cold]
#[inline(never)]
fn hash_util_legal_keys(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let hid = hash_util_require_hash_id(vm, v)?;
    let gen = vm.heap.gen_of(hid);
    let keys: Vec<String> = if let Some(allowed) = vm.restricted_hashes.get(&(hid, gen)) {
        allowed.iter().cloned().collect()
    } else if let Some(allowed) = shared_get_restricted_keys(vm, hid) {
        allowed.into_iter().collect()
    } else {
        hash_util_live_keys(vm, hid)
    };
    let count = keys.len() as i64;
    if ctx == Context::List {
        vm.list_buf.clear();
        for k in keys {
            let sv = vm.heap.alloc_str(k);
            vm.list_buf.push(sv);
        }
        vm.list_written = true;
    }
    Ok(Value::from_i48_unchecked(count))
}

#[cold]
#[inline(never)]
fn hash_util_hidden_keys(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let hid = hash_util_require_hash_id(vm, v)?;
    let gen = vm.heap.gen_of(hid);
    let restricted = vm
        .restricted_hashes
        .get(&(hid, gen))
        .cloned()
        .or_else(|| shared_get_restricted_keys(vm, hid));
    let hidden: Vec<String> = if let Some(allowed) = restricted {
        allowed
            .into_iter()
            .filter(|k| !hash_util_contains_key(vm, hid, k))
            .collect()
    } else {
        Vec::new()
    };
    let count = hidden.len() as i64;
    if ctx == Context::List {
        vm.list_buf.clear();
        for k in hidden {
            let sv = vm.heap.alloc_str(k);
            vm.list_buf.push(sv);
        }
        vm.list_written = true;
    }
    Ok(Value::from_i48_unchecked(count))
}

#[cold]
#[inline(never)]
fn encode_utf8_on(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let (cur, cur_owned) = utf8_read_slot_val_maybe_tied(vm, v)?;
    let res = (|| -> VmResult<Value> {
        if !cur.is_defined(&vm.heap) {
            return Ok(Value::UNDEF);
        }
        let is_lvalue = utf8_cell_target(vm, v).is_some()
            || v.as_heap()
                .and_then(|id| vm.heap.get(id))
                .is_some_and(|o| matches!(o, HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }));
        if !is_lvalue {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        let was_utf8 = is_utf8_flagged(vm, cur);
        let mut was_tainted = vm.taint_mode != 0 && (vm.is_tainted(v) || vm.is_tainted(cur));
        let (s, ov_tainted) = if !vm.overloads.is_empty() && vm.is_overloaded(cur) {
            vm.overload_to_perl_string_tainted_cold(cur)?
        } else {
            (cur.to_perl_string(&vm.heap, &vm.interner).into_owned(), false)
        };
        was_tainted |= ov_tainted;
        if was_tainted && vm.taint_mode != 0 {
            vm.overload_taint_seen = true;
        }
        let mut malformed_reason: Option<&'static str> = None;
        let on_str = if !was_utf8 && !s.is_ascii() {
            let raw = perl_str_to_raw_bytes(&s, false);
            match String::from_utf8(raw) {
                Ok(decoded) => decoded,
                Err(e) => {
                    malformed_reason = Some(if e.utf8_error().error_len().is_none() {
                        "unexpected end of string"
                    } else {
                        "unexpected continuation byte"
                    });
                    s
                }
            }
        } else {
            s
        };
        let sid = vm.heap.alloc(HeapObj::Str(on_str));
        if let Some(slot) = vm.heap.slot_mut(sid) {
            slot.header.ascii_state = 2;
        }
        if let Some(reason) = malformed_reason {
            vm.record_malformed_utf8_str_cold(sid, reason);
        }
        let nv = Value::from_heap(sid);
        mark_utf8_str_val(vm, nv);
        if was_tainted && vm.taint_mode != 0 {
            vm.mark_tainted(nv);
        }
        let wres = utf8_write_back(vm, v, nv);
        vm.heap.release(nv);
        wres?;
        Ok(if was_utf8 { Value::ONE } else { Value::FALSE })
    })();
    if cur_owned {
        vm.heap.release(cur);
    }
    res
}

#[cold]
#[inline(never)]
fn encode_utf8_off(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let (cur, cur_owned) = utf8_read_slot_val_maybe_tied(vm, v)?;
    let res = (|| -> VmResult<Value> {
        if !cur.is_defined(&vm.heap) {
            return Ok(Value::UNDEF);
        }
        let is_lvalue = utf8_cell_target(vm, v).is_some()
            || v.as_heap()
                .and_then(|id| vm.heap.get(id))
                .is_some_and(|o| matches!(o, HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }));
        if !is_lvalue {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        let was_utf8 = is_utf8_flagged(vm, cur);
        let mut was_tainted = vm.taint_mode != 0 && (vm.is_tainted(v) || vm.is_tainted(cur));
        let (s, ov_tainted) = if !vm.overloads.is_empty() && vm.is_overloaded(cur) {
            vm.overload_to_perl_string_tainted_cold(cur)?
        } else {
            (cur.to_perl_string(&vm.heap, &vm.interner).into_owned(), false)
        };
        was_tainted |= ov_tainted;
        if was_tainted && vm.taint_mode != 0 {
            vm.overload_taint_seen = true;
        }
        // Turning off UTF-8 flag exposes raw UTF-8 octets as Latin-1 code points when wide/utf8-flagged
        let off_str = if was_utf8 && !s.is_ascii() {
            s.as_bytes().iter().map(|&b| b as char).collect::<String>()
        } else {
            s
        };
        let sid = vm.heap.alloc(HeapObj::Str(off_str));
        if let Some(slot) = vm.heap.slot_mut(sid) {
            slot.header.ascii_state = 4;
        }
        let nv = Value::from_heap(sid);
        if was_tainted && vm.taint_mode != 0 {
            vm.mark_tainted(nv);
        }
        let wres = utf8_write_back(vm, v, nv);
        vm.heap.release(nv);
        wres?;
        Ok(if was_utf8 { Value::ONE } else { Value::FALSE })
    })();
    if cur_owned {
        vm.heap.release(cur);
    }
    res
}

#[inline(never)]
pub(crate) fn titlecase_char_string(c: char) -> String {
    match c {
        '\u{00DF}' => "Ss".to_owned(),
        '\u{01C4}' | '\u{01C5}' | '\u{01C6}' => "\u{01C5}".to_owned(),
        '\u{01C7}' | '\u{01C8}' | '\u{01C9}' => "\u{01C8}".to_owned(),
        '\u{01CA}' | '\u{01CB}' | '\u{01CC}' => "\u{01CB}".to_owned(),
        '\u{01F1}' | '\u{01F2}' | '\u{01F3}' => "\u{01F2}".to_owned(),
        '\u{0587}' => "\u{0535}\u{0582}".to_owned(),
        '\u{1F80}'..='\u{1F87}' => {
            char::from_u32(0x1F88 + (c as u32 - 0x1F80)).unwrap_or(c).to_string()
        }
        '\u{1F88}'..='\u{1F8F}' => c.to_string(),
        '\u{1F90}'..='\u{1F97}' => {
            char::from_u32(0x1F98 + (c as u32 - 0x1F90)).unwrap_or(c).to_string()
        }
        '\u{1F98}'..='\u{1F9F}' => c.to_string(),
        '\u{1FA0}'..='\u{1FA7}' => {
            char::from_u32(0x1FA8 + (c as u32 - 0x1FA0)).unwrap_or(c).to_string()
        }
        '\u{1FA8}'..='\u{1FAF}' => c.to_string(),
        '\u{1FB2}' => "\u{1FBA}\u{0345}".to_owned(),
        '\u{1FB3}' | '\u{1FBC}' => "\u{1FBC}".to_owned(),
        '\u{1FB4}' => "\u{0386}\u{0345}".to_owned(),
        '\u{1FB7}' => "\u{0391}\u{0342}\u{0345}".to_owned(),
        '\u{1FC2}' => "\u{1FCA}\u{0345}".to_owned(),
        '\u{1FC3}' | '\u{1FCC}' => "\u{1FCC}".to_owned(),
        '\u{1FC4}' => "\u{0389}\u{0345}".to_owned(),
        '\u{1FC7}' => "\u{0397}\u{0342}\u{0345}".to_owned(),
        '\u{1FF2}' => "\u{1FFA}\u{0345}".to_owned(),
        '\u{1FF3}' | '\u{1FFC}' => "\u{1FFC}".to_owned(),
        '\u{1FF4}' => "\u{038F}\u{0345}".to_owned(),
        '\u{1FF7}' => "\u{03A9}\u{0342}\u{0345}".to_owned(),
        '\u{FB00}' => "Ff".to_owned(),
        '\u{FB01}' => "Fi".to_owned(),
        '\u{FB02}' => "Fl".to_owned(),
        '\u{FB03}' => "Ffi".to_owned(),
        '\u{FB04}' => "Ffl".to_owned(),
        '\u{FB05}' | '\u{FB06}' => "St".to_owned(),
        '\u{FB13}' => "\u{0544}\u{0576}".to_owned(),
        '\u{FB14}' => "\u{0544}\u{0565}".to_owned(),
        '\u{FB15}' => "\u{0544}\u{056B}".to_owned(),
        '\u{FB16}' => "\u{054E}\u{0576}".to_owned(),
        '\u{FB17}' => "\u{0544}\u{056D}".to_owned(),
        _ => c.to_uppercase().to_string(),
    }
}

fn ucd_unicode_version(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(vm.heap.alloc_str("15.1.0".to_owned()))
}

#[cold]
#[inline(never)]
fn ucd_prop_invmap(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let prop = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let mode = match prop.to_ascii_lowercase().replace(['_', '-', ' '], "").as_str() {
        "lowercasemapping" | "lc" => 0u8,
        "uppercasemapping" | "uc" => 1u8,
        "titlecasemapping" | "tc" => 2u8,
        "casefolding" | "cf" => 3u8,
        _ => return Ok(Value::UNDEF),
    };

    let mut invlist: Vec<Value> = Vec::with_capacity(2048);
    let mut invmap: Vec<Value> = Vec::with_capacity(2048);
    // Track open range: None = default(0), Some(delta) = simple single-char delta
    let mut cur_kind: Option<Option<i64>> = None; // None = not started; Some(None) = default(0); Some(Some(delta)) = simple delta

    for cp in 0u32..=0x10FFFF {
        let mapped: Option<Vec<u32>> = if let Some(ch) = char::from_u32(cp) {
            let out_chars: Vec<u32> = match mode {
                0 => ch.to_lowercase().map(|c| c as u32).collect(),
                1 => ch.to_uppercase().map(|c| c as u32).collect(),
                2 => titlecase_char_string(ch).chars().map(|c| c as u32).collect(),
                _ => {
                    // Full case folding: `ß` -> "ss", etc., falling back to lowercase
                    match ch {
                        '\u{00DF}' => vec![b's' as u32, b's' as u32],
                        '\u{1E9E}' => vec![b's' as u32, b's' as u32],
                        _ => ch.to_lowercase().map(|c| c as u32).collect(),
                    }
                }
            };
            if out_chars.len() == 1 && out_chars[0] == cp {
                None
            } else {
                Some(out_chars)
            }
        } else {
            None
        };

        match mapped {
            None => {
                if cur_kind != Some(None) {
                    invlist.push(Value::from_i48_unchecked(cp as i64));
                    invmap.push(Value::ZERO);
                    cur_kind = Some(None);
                }
            }
            Some(ref v) if v.len() == 1 => {
                let delta = (v[0] as i64) - (cp as i64);
                if cur_kind != Some(Some(delta)) {
                    invlist.push(Value::from_i48_unchecked(cp as i64));
                    invmap.push(Value::from_i48_unchecked(v[0] as i64));
                    cur_kind = Some(Some(delta));
                }
            }
            Some(v) => {
                invlist.push(Value::from_i48_unchecked(cp as i64));
                let arr_vals: Vec<Value> = v
                    .into_iter()
                    .map(|c| Value::from_i48_unchecked(c as i64))
                    .collect();
                let aid = vm.heap.alloc(HeapObj::Array(arr_vals));
                let aref = vm.heap.alloc_ref(aid);
                vm.heap.release_id(aid);
                invmap.push(aref);
                cur_kind = None; // Multi-char mapping is always a 1-element range
            }
        }
    }
    invlist.push(Value::from_i48_unchecked(0x110000));
    invmap.push(Value::ZERO);

    let il_id = vm.heap.alloc(HeapObj::Array(invlist));
    let il_ref = vm.heap.alloc_ref(il_id);
    vm.heap.release_id(il_id);

    let im_id = vm.heap.alloc(HeapObj::Array(invmap));
    let im_ref = vm.heap.alloc_ref(im_id);
    vm.heap.release_id(im_id);

    let fmt_v = vm.heap.alloc_str("a".to_owned());
    let def_v = Value::ZERO;

    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.extend_from_slice(&[il_ref, im_ref, fmt_v, def_v]);
        vm.list_written = true;
        Ok(Value::from_i48_unchecked(4))
    } else {
        vm.heap.release(il_ref);
        vm.heap.release(im_ref);
        vm.heap.release(fmt_v);
        Ok(Value::from_i48_unchecked(4))
    }
}

#[cold]
#[inline(never)]
fn ucd_all_casefolds(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut top = crate::gc::PerlHash::new();
    let mut utf8_buf = [0u8; 4];
    for cp in 0u32..=0x10FFFF {
        let Some(ch) = char::from_u32(cp) else { continue };
        let folded_str = crate::value::perl_fc(ch.encode_utf8(&mut utf8_buf));
        let folded: Vec<u32> = folded_str.chars().map(|c| c as u32).collect();
        if folded.len() == 1 && folded[0] == cp {
            continue;
        }
        let mut entry = crate::gc::PerlHash::new();
        let code_hex = format!("{:04X}", cp);
        let full_hex = folded
            .iter()
            .map(|c| format!("{:04X}", c))
            .collect::<Vec<_>>()
            .join(" ");
        let status = if folded.len() > 1 { "F" } else { "C" };
        let simple_hex = if folded.len() == 1 {
            full_hex.clone()
        } else {
            let mut lc = ch.to_lowercase();
            match (lc.next(), lc.next()) {
                (Some(sc), None) if (sc as u32) != cp => format!("{:04X}", sc as u32),
                _ => String::new(),
            }
        };
        entry.insert("code".to_owned(), vm.heap.alloc_str(code_hex));
        entry.insert("status".to_owned(), vm.heap.alloc_str(status.to_owned()));
        entry.insert("mapping".to_owned(), vm.heap.alloc_str(full_hex.clone()));
        entry.insert("full".to_owned(), vm.heap.alloc_str(full_hex));
        entry.insert("simple".to_owned(), vm.heap.alloc_str(simple_hex));
        let ehid = vm.heap.alloc_hash_from(entry);
        let eref = vm.heap.alloc_ref(ehid);
        vm.heap.release_id(ehid);
        top.insert(cp.to_string(), eref);
    }
    let hid = vm.heap.alloc_hash_from(top);
    let rv = vm.heap.alloc_ref(hid);
    vm.heap.release_id(hid);
    Ok(rv)
}

// =========================================================================
// @INC Tied / Hook Resolution Helpers
// =========================================================================

struct IncHookCall {
    callee: Value,
}

#[cold]
#[inline(never)]
fn call_tied_inc_method(
    vm: &mut Vm,
    tie_obj: Value,
    method: &str,
    extra: &[Value],
) -> VmResult<Option<Value>> {
    let Some(tid) = tie_obj.as_blessable_or_target(&vm.heap) else {
        return Ok(None);
    };
    let Some(pkg) = vm.heap.blessed(tid) else {
        return Ok(None);
    };
    let msym = vm.interner.intern(method);
    let mro = vm.linear_isa(pkg);
    let Some(code) = mro.iter().find_map(|&c| vm.find_sub_in_pkg(c, msym)) else {
        return Ok(None);
    };
    let mut call_args = Vec::with_capacity(1 + extra.len());
    vm.heap.retain(tie_obj);
    call_args.push(tie_obj);
    for &a in extra {
        vm.heap.retain(a);
        call_args.push(a);
    }
    let saved_list = std::mem::take(&mut vm.list_buf);
    let saved_lw = vm.list_written;
    let res = vm.call_value(code, call_args, Context::Scalar);
    for v in vm.list_buf.drain(..) {
        vm.heap.release(v);
    }
    vm.list_buf = saved_list;
    vm.list_written = saved_lw;
    Ok(Some(res?))
}

#[inline(never)]
fn read_inc_array(vm: &mut Vm) -> VmResult<Vec<Value>> {
    let Some(inc_id) = vm.get_global_array_opt(SymId::MAIN, SymId::INC) else {
        return Ok(Vec::new());
    };
    if let Some(tie_obj) = vm.tied_arrays.get_live(inc_id, &vm.heap) {
        vm.heap.retain(tie_obj);
        let sz_res = call_tied_inc_method(vm, tie_obj, "FETCHSIZE", &[]);
        let sz = match sz_res {
            Ok(Some(v)) => {
                let raw_sz = v.to_i64(&vm.heap);
                vm.heap.release(v);
                if raw_sz < 0 || raw_sz > i32::MAX as i64 {
                    vm.heap.release(tie_obj);
                    return Err(vm.err_at("FETCHSIZE returned a negative value"));
                }
                raw_sz as usize
            }
            Ok(None) => 0,
            Err(e) => {
                vm.heap.release(tie_obj);
                return Err(e);
            }
        };
        let mut out = Vec::new();
        for i in 0..sz {
            if let Err(e) = vm.check_heap_budget_add(std::mem::size_of::<Value>()) {
                for v in out {
                    vm.heap.release(v);
                }
                vm.heap.release(tie_obj);
                return Err(e);
            }
            let idx_v = Value::from_i48_unchecked(i as i64);
            match call_tied_inc_method(vm, tie_obj, "FETCH", &[idx_v]) {
                Ok(Some(val)) => out.push(val),
                Ok(None) => out.push(Value::UNDEF),
                Err(e) => {
                    for v in out {
                        vm.heap.release(v);
                    }
                    vm.heap.release(tie_obj);
                    return Err(e);
                }
            }
        }
        vm.heap.release(tie_obj);
        return Ok(out);
    }
    let raw: Vec<Value> = match vm.heap.get(inc_id) {
        Some(HeapObj::Array(arr)) => arr.clone(),
        _ => return Ok(Vec::new()),
    };
    let mut out = Vec::with_capacity(raw.len());
    for v in raw {
        if let Some(cid) = v.as_heap() {
            if matches!(vm.heap.get(cid), Some(HeapObj::ScalarCell(_))) {
                match vm.read_cell_maybe_tied(cid) {
                    Ok(rv) => {
                        out.push(rv);
                        continue;
                    }
                    Err(e) => {
                        for ov in out {
                            vm.heap.release(ov);
                        }
                        return Err(e);
                    }
                }
            }
        }
        vm.heap.retain(v);
        out.push(v);
    }
    Ok(out)
}

#[inline(never)]
fn resolve_inc_hook(
    vm: &mut Vm,
    entry: Value,
    inc_key: &str,
    do_import: bool,
) -> VmResult<Option<IncHookCall>> {
    let Some(id) = entry.as_heap() else {
        return Ok(None);
    };
    match vm.heap.get(id) {
        Some(HeapObj::Closure { .. }) => Ok(Some(IncHookCall { callee: entry })),
        Some(HeapObj::Ref(tid)) => {
            let tid = *tid;
            if let Some(pkg) = vm.heap.blessed(tid) {
                let inc_sym = vm.interner.intern("INC");
                let mro = vm.linear_isa(pkg);
                return Ok(mro
                    .iter()
                    .find_map(|&c| vm.find_sub_in_pkg(c, inc_sym))
                    .map(|callee| IncHookCall { callee }));
            }
            if let Some(HeapObj::Array(arr)) = vm.heap.get(tid) {
                let first = arr.first().copied().unwrap_or(Value::UNDEF);
                if first
                    .as_heap()
                    .and_then(|fid| vm.heap.get(fid))
                    .is_some_and(|o| matches!(o, HeapObj::Closure { .. }))
                {
                    return Ok(Some(IncHookCall { callee: first }));
                }
                let reason = if !first.is_defined(&vm.heap) {
                    "Can't use an undefined value as a subroutine reference"
                } else {
                    "Not a CODE reference"
                };
                if do_import {
                    return Err(vm.err_at(reason));
                }
                // Prefix with "Can't locate <mod>: " so `exec_require_module_op` does not
                // poison `$INC{$mod} = undef` before any module file was opened/compiled.
                return Err(vm.err_at(&format!("Can't locate {}: {}", inc_key, reason)));
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

#[cold]
#[inline(never)]
fn inc_hook_return_is_valid(vm: &Vm, ret_items: &[Value]) -> bool {
    let Some(&first) = ret_items.first() else {
        return false;
    };
    if !first.is_defined(&vm.heap) {
        return false;
    }
    // Check if the first return item is a scalar ref, filehandle/glob, or coderef.
    // A plain false scalar (like `!1` or `""` or `0`) means "decline to load".
    let Some(id) = first.as_heap() else {
        return false;
    };
    match vm.heap.get(id) {
        Some(HeapObj::Closure { .. } | HeapObj::Io(_) | HeapObj::Glob(_)) => true,
        Some(HeapObj::Ref(tid)) => matches!(
            vm.heap.get(*tid),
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

#[inline(never)]
fn format_cant_locate_error_mut(vm: &mut Vm, inc_key: &str) -> String {
    let entries = read_inc_array(vm).unwrap_or_default();
    let mut inc_list = String::new();
    for (idx, &v) in entries.iter().enumerate() {
        if idx > 0 {
            inc_list.push(' ');
        }
        inc_list.push_str(&v.to_perl_string(&vm.heap, &vm.interner));
    }
    for v in entries {
        vm.heap.release(v);
    }
    let hint = if let Some(stem) = inc_key.strip_suffix(".pm") {
        let parts: Vec<&str> = stem.split('/').collect();
        let valid_mod = !parts.is_empty()
            && parts.iter().all(|seg| {
                let mut chs = seg.chars();
                match chs.next() {
                    Some(c) if c == '_' || c.is_alphabetic() => {
                        chs.all(|c2| c2 == '_' || c2.is_alphanumeric())
                    }
                    _ => false,
                }
            })
            || (parts.len() > 1
                && parts[0].chars().next().is_some_and(|c| c == '_' || c.is_alphabetic())
                && parts[0].chars().all(|c| c == '_' || c.is_alphanumeric())
                && parts[1..].iter().all(|seg| {
                    !seg.is_empty() && seg.chars().all(|c| c == '_' || c.is_alphanumeric())
                }));
        if valid_mod {
            format!(" (you may need to install the {} module)", parts.join("::"))
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    format!(
        "Can't locate {} in @INC{} (@INC contains: {}) at {} line {}.\n",
        inc_key,
        hint,
        inc_list,
        vm.current_file(),
        vm.current_line()
    )
}

// =========================================================================
// base / parent runtime import
// =========================================================================

#[cold]
#[inline(never)]
fn pkg_has_in_memory_symbols(vm: &Vm, pkg_name: &str) -> bool {
    let norm = pkg_name.trim_start_matches("::");
    let Some(psym) = vm.interner.get(norm) else {
        return false;
    };
    vm.stashes
        .keys()
        .any(|&(p, n)| p == psym && n != SymId::EMPTY)
}

#[cold]
#[inline(never)]
fn apply_base_or_parent(
    vm: &mut Vm,
    is_base: bool,
    caller_pkg: SymId,
    class_args: &[Value],
) -> VmResult<()> {
    vm.check_stash_new_glob_allowed(caller_pkg, SymId::ISA)?;
    let isa_id = vm.get_global_array(caller_pkg, SymId::ISA);
    let mut norequire = false;
    for (idx, &a) in class_args.iter().enumerate() {
        let s = vm.require_untainted_str(a, "dependency in require")?;
        if !is_base && idx == 0 && s == "-norequire" {
            norequire = true;
            continue;
        }
        if s.is_empty() {
            continue;
        }
        if !norequire {
            if let Err(e) = vm.require_module_via_global(&s) {
                let allow_in_memory =
                    is_base && e.starts_with("Can't locate ") && pkg_has_in_memory_symbols(vm, &s);
                if !allow_in_memory {
                    return Err(e);
                }
            }
        }
        if let Some(tie_obj) = vm.tied_arrays.get_live(isa_id, &vm.heap) {
            let sv = vm.heap.alloc_str(s);
            let res = call_tied_inc_method(vm, tie_obj, "PUSH", &[sv]);
            vm.heap.release(sv);
            if let Some(rv) = res? {
                vm.heap.release(rv);
            }
            continue;
        }
        if vm.is_readonly(isa_id)
            || vm.is_readonly_match_array(isa_id)
            || shared_is_readonly(vm, isa_id)
        {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        let sv = vm.heap.alloc_str(s);
        if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(isa_id) {
            arr.push(sv);
        }
    }
    vm.bump_isa_epoch();
    Ok(())
}

#[cold]
#[inline(never)]
fn base_or_parent_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let base_pkg = vm.interner.intern("base");
    let parent_pkg = vm.interner.intern("parent");
    let cur_pkg = vm.current_package();
    let caller_pkg = if cur_pkg == base_pkg || cur_pkg == parent_pkg {
        vm.caller_package()
    } else {
        cur_pkg
    };
    let is_base = args
        .first()
        .map(|&v| v.to_perl_string(&vm.heap, &vm.interner) == "base")
        .unwrap_or(false);
    apply_base_or_parent(vm, is_base, caller_pkg, args.get(1..).unwrap_or(&[]))?;
    Ok(Value::ONE)
}

// =========================================================================
// UNIVERSAL (import + VERSION)
// =========================================================================

#[cold]
#[inline(never)]
fn universal_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() > 1 {
        return Err(vm.err_at_cur("UNIVERSAL does not export anything"));
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn parse_perl_version_tuple(raw: &str) -> Result<Vec<i64>, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(format!("Invalid version format (empty)"));
    }
    // Check for v-string or dotted-decimal (v1.2.3 or 1.2.3)
    let stripped = s.strip_prefix('v').or_else(|| s.strip_prefix('V'));
    let dot_count = s.chars().filter(|&c| c == '.').count();
    if stripped.is_some() || dot_count >= 2 {
        let body = stripped.unwrap_or(s);
        if body.is_empty() {
            return Err(format!("Invalid version format (non-numeric data)"));
        }
        let mut parts = Vec::new();
        for seg in body.split('.') {
            let clean: String = seg.chars().filter(|&c| c != '_').collect();
            if clean.is_empty() || !clean.chars().all(|c| c.is_ascii_digit()) {
                return Err(format!("Invalid version format (non-numeric data)"));
            }
            let n = clean
                .parse::<i64>()
                .map_err(|_| "Invalid version format (overflow)".to_owned())?;
            parts.push(n);
        }
        return Ok(parts);
    }
    // Numeric decimal version (e.g. 2.718, 1.005, 5.034001, 2, .5)
    let clean: String = s.chars().filter(|&c| c != '_').collect();
    if clean.is_empty() {
        return Err("Invalid version format (non-numeric data)".to_owned());
    }
    let mut iter = clean.split('.');
    let int_part = iter.next().unwrap_or("");
    let frac_part = iter.next();
    if iter.next().is_some() {
        return Err("Invalid version format (non-numeric data)".to_owned());
    }
    if (int_part.is_empty() && frac_part.map_or(true, |f| f.is_empty()))
        || !int_part.chars().all(|c| c.is_ascii_digit())
        || frac_part.is_some_and(|f| !f.chars().all(|c| c.is_ascii_digit()))
    {
        return Err("Invalid version format (non-numeric data)".to_owned());
    }
    let major = if int_part.is_empty() {
        0
    } else {
        int_part
            .parse::<i64>()
            .map_err(|_| "Invalid version format (overflow)".to_owned())?
    };
    let mut parts = vec![major];
    if let Some(frac) = frac_part {
        if !frac.is_empty() {
            // Perl 5 groups decimal version fractional digits in 3-digit chunks, right-padded with 0
            let bytes = frac.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let mut val = 0i64;
                for j in 0..3 {
                    val *= 10;
                    if i + j < bytes.len() {
                        val += (bytes[i + j] - b'0') as i64;
                    }
                }
                parts.push(val);
                i += 3;
            }
        }
    }
    Ok(parts)
}

#[cold]
#[inline(never)]
fn compare_version_tuples(a: &[i64], b: &[i64]) -> std::cmp::Ordering {
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let va = a.get(i).copied().unwrap_or(0);
        let vb = b.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

#[cold]
#[inline(never)]
pub(crate) fn universal_version(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&inv) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let pkg_name = if let Some(tid) = inv.as_blessable_or_target(&vm.heap) {
        match vm.heap.blessed(tid) {
            Some(p) => vm.interner.resolve(p).to_owned(),
            None => {
                return Err(vm.err_at_cur("Can't call method \"VERSION\" on unblessed reference"));
            }
        }
    } else {
        let raw = inv.to_perl_string(&vm.heap, &vm.interner).into_owned();
        raw.strip_prefix("main::").unwrap_or(&raw).to_owned()
    };
    let pkg_sym = vm.interner.intern(&pkg_name);
    let ver_sym = vm.interner.intern("VERSION");
    let cur_ver = vm.get_global_scalar(pkg_sym, ver_sym);

    if let Some(&req_val) = args.get(1) {
        if req_val.is_defined(&vm.heap) {
            let req_str = req_val.to_perl_string(&vm.heap, &vm.interner).into_owned();
            let req_tup = parse_perl_version_tuple(&req_str).map_err(|e| vm.err_at_cur(&e))?;
            if !cur_ver.is_defined(&vm.heap) {
                return Err(format!(
                    "{} does not define ${}::VERSION--version check failed at {} line {}.\n",
                    pkg_name,
                    pkg_name,
                    vm.current_file(),
                    vm.current_line()
                ));
            }
            let cur_str = cur_ver.to_perl_string(&vm.heap, &vm.interner).into_owned();
            let cur_tup = parse_perl_version_tuple(&cur_str).map_err(|e| {
                format!("{} at {} line {}.\n", e, vm.current_file(), vm.current_line())
            })?;
            if compare_version_tuples(&cur_tup, &req_tup) == std::cmp::Ordering::Less {
                return Err(format!(
                    "{} version {} required--this is only version {} at {} line {}.\n",
                    pkg_name,
                    req_str,
                    cur_str,
                    vm.current_file(),
                    vm.current_line()
                ));
            }
        }
    }
    vm.heap.retain(cur_ver);
    Ok(cur_ver)
}

// =========================================================================
// B Introspection Module (B::svref_2object, B::GV, B::CV, B::HV, B::SV, ...)
// =========================================================================

const B_GVF_IMPORTED_SV: i64 = 0x10;
const B_GVF_IMPORTED_AV: i64 = 0x20;
const B_GVF_IMPORTED_HV: i64 = 0x40;
const B_GVF_IMPORTED_CV: i64 = 0x80;
const B_GVF_IMPORTED: i64 = 0xf0;

const B_CVF_METHOD: i64 = 0x0004;
const B_CVF_ANON: i64 = 0x0008;
const B_CVF_CLONE: i64 = 0x0010;
const B_CVF_CLONED: i64 = 0x0020;
const B_CVF_CONST: i64 = 0x0040;
const B_CVF_LVALUE: i64 = 0x0080;
const B_CVF_ISXSUB: i64 = 0x0400;

#[cold]
#[inline(never)]
fn register_b_module(vm: &mut Vm, pkg: SymId) {
    register_native(vm, pkg, "svref_2object", b_svref_2object, false);
    register_native(vm, pkg, "class", b_class, false);
    register_native(vm, pkg, "sv_undef", b_sv_undef, false);
    register_native(vm, pkg, "sv_yes", b_sv_undef, false);
    register_native(vm, pkg, "sv_no", b_sv_undef, false);
    register_native(vm, pkg, "walkoptree", b_walkoptree, false);
    register_native_if_absent(vm, pkg, "import", exporter_import, false);

    let consts = [
        ("GVf_IMPORTED_SV", B_GVF_IMPORTED_SV),
        ("GVf_IMPORTED_AV", B_GVF_IMPORTED_AV),
        ("GVf_IMPORTED_HV", B_GVF_IMPORTED_HV),
        ("GVf_IMPORTED_CV", B_GVF_IMPORTED_CV),
        ("GVf_IMPORTED", B_GVF_IMPORTED),
        ("CVf_METHOD", B_CVF_METHOD),
        ("CVf_ANON", B_CVF_ANON),
        ("CVf_CLONE", B_CVF_CLONE),
        ("CVf_CLONED", B_CVF_CLONED),
        ("CVf_CONST", B_CVF_CONST),
        ("CVf_LVALUE", B_CVF_LVALUE),
        ("CVf_ISXSUB", B_CVF_ISXSUB),
    ];
    for (cname, cval) in consts {
        register_const(vm, pkg, cname, Value::from_i48_unchecked(cval), false);
    }
    register_export_ok(
        vm,
        pkg,
        &[
            "svref_2object", "class", "sv_undef", "sv_yes", "sv_no", "walkoptree",
            "GVf_IMPORTED_SV", "GVf_IMPORTED_AV", "GVf_IMPORTED_HV", "GVf_IMPORTED_CV",
            "GVf_IMPORTED", "CVf_METHOD", "CVf_ANON", "CVf_CLONE", "CVf_CLONED",
            "CVf_CONST", "CVf_LVALUE", "CVf_ISXSUB",
        ],
    );

    let b_sv_pkg = vm.interner.intern("B::SV");
    register_native(vm, b_sv_pkg, "REFCNT", b_sv_refcnt, false);
    register_native(vm, b_sv_pkg, "FLAGS", b_sv_flags, false);

    let b_gv_pkg = vm.interner.intern("B::GV");
    register_native(vm, b_gv_pkg, "GvFLAGS", b_gv_flags, false);
    register_native(vm, b_gv_pkg, "NAME", b_gv_name, false);
    register_native(vm, b_gv_pkg, "SAFENAME", b_gv_name, false);
    register_native(vm, b_gv_pkg, "STASH", b_gv_stash, false);
    register_native(vm, b_gv_pkg, "CV", b_gv_cv, false);
    register_native(vm, b_gv_pkg, "EGV", b_gv_egv, false);
    register_native(vm, b_gv_pkg, "isGV_with_GP", b_gv_is_gp, false);

    let b_cv_pkg = vm.interner.intern("B::CV");
    register_native(vm, b_cv_pkg, "GV", b_cv_gv, false);
    register_native(vm, b_cv_pkg, "CvFLAGS", b_cv_flags, false);
    register_native(vm, b_cv_pkg, "STASH", b_cv_stash, false);
    register_native(vm, b_cv_pkg, "FILE", b_cv_file, false);
    register_native(vm, b_cv_pkg, "ROOT", b_cv_root, false);

    let b_hv_pkg = vm.interner.intern("B::HV");
    register_native(vm, b_hv_pkg, "NAME", b_hv_name, false);

    run_embedded_module_source(vm, 
        r#"
        package B;
        our @EXPORT_OK = qw(
            svref_2object class sv_undef sv_yes sv_no walkoptree
            GVf_IMPORTED_SV GVf_IMPORTED_AV GVf_IMPORTED_HV GVf_IMPORTED_CV GVf_IMPORTED
            CVf_METHOD CVf_ANON CVf_CLONE CVf_CLONED CVf_CONST CVf_LVALUE CVf_ISXSUB
        );
        package B::OBJECT;
        package B::SV;      our @ISA = ('B::OBJECT');
        package B::NULL;    our @ISA = ('B::SV');
        package B::SPECIAL; our @ISA = ('B::SV');
        package B::IV;      our @ISA = ('B::SV');
        package B::NV;      our @ISA = ('B::SV');
        package B::PV;      our @ISA = ('B::SV');
        package B::RV;      our @ISA = ('B::SV');
        package B::PVIV;    our @ISA = ('B::IV', 'B::PV');
        package B::PVNV;    our @ISA = ('B::NV', 'B::PVIV');
        package B::PVMG;    our @ISA = ('B::PVNV');
        package B::GV;      our @ISA = ('B::PVMG');
        package B::CV;      our @ISA = ('B::PVMG');
        package B::HV;      our @ISA = ('B::PVMG');
        package B::AV;      our @ISA = ('B::PVMG');
        package B::IO;      our @ISA = ('B::PVMG');
        package B::REGEXP;  our @ISA = ('B::PVMG');
        package B::OP;      our @ISA = ('B::OBJECT');
        sub name { 'null' }
        sub first { bless {}, 'B::NULL' }
        sub next { bless {}, 'B::NULL' }
        sub sibling { bless {}, 'B::NULL' }
        1;
        "#,
        "<B.pm>",
        SymId::MAIN,
    );
}

#[cold]
#[inline(never)]
fn b_make_blessed_hash(vm: &mut Vm, class_name: &str, fields: &[(&str, Value)]) -> Value {
    let mut h = PerlHash::new();
    for &(k, v) in fields {
        h.insert(k.to_owned(), v);
    }
    let hid = vm.heap.alloc_hash_from(h);
    let cls = vm.interner.intern(class_name);
    vm.heap.set_blessed(hid, Some(cls));
    let rv = vm.heap.alloc_ref(hid);
    vm.heap.release_id(hid);
    rv
}

#[cold]
#[inline(never)]
fn b_self_field(vm: &Vm, self_val: Value, key: &str) -> Option<Value> {
    let hid = self_val.as_ref_target(&vm.heap)?;
    match vm.heap.get(hid) {
        Some(HeapObj::Hash(m)) => m.get(key).copied(),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn b_make_special(vm: &mut Vm) -> Value {
    b_make_blessed_hash(vm, "B::SPECIAL", &[])
}

#[cold]
#[inline(never)]
fn b_make_hv(vm: &mut Vm, stash_name: &str) -> Value {
    let nv = vm.heap.alloc_str(stash_name.to_owned());
    b_make_blessed_hash(vm, "B::HV", &[("_name", nv)])
}

#[cold]
#[inline(never)]
fn b_make_gv(vm: &mut Vm, pkg_name: &str, glob_name: &str, gid_opt: Option<GcId>) -> Value {
    let pv = vm.heap.alloc_str(pkg_name.to_owned());
    let nv = vm.heap.alloc_str(glob_name.to_owned());
    let gv = Value::from_i48_unchecked(gid_opt.map(|g| g.0 as i64).unwrap_or(-1));
    b_make_blessed_hash(vm, "B::GV", &[("_pkg", pv), ("_name", nv), ("_gid", gv)])
}

#[cold]
#[inline(never)]
fn b_make_cv(vm: &mut Vm, cid: GcId, func_id: u32, closure_pkg: SymId) -> Value {
    let (pkg_sym, sub_name, file_name, is_const, is_xsub) =
        if func_id == u32::MAX {
            (closure_pkg, String::new(), vm.current_file(), false, false)
        } else if (func_id & 0x8000_0000) != 0 {
            (closure_pkg, String::new(), String::new(), false, true)
        } else if let Some(cs) = vm.subs.get(func_id as usize) {
            let ns = vm.interner.resolve(cs.name).to_owned();
            let fs = vm.interner.resolve(cs.file).to_owned();
            (cs.package, ns, fs, cs.is_const_sub, false)
        } else {
            (closure_pkg, String::new(), String::new(), false, false)
        };
    let pkg_str = vm.interner.resolve(pkg_sym).to_owned();
    let pv = vm.heap.alloc_str(pkg_str);
    let nv = vm.heap.alloc_str(sub_name);
    let fv = vm.heap.alloc_str(file_name);
    b_make_blessed_hash(
        vm,
        "B::CV",
        &[
            ("_cid", Value::from_i48_unchecked(cid.0 as i64)),
            ("_fid", Value::from_i48_unchecked(func_id as i64)),
            ("_pkg", pv),
            ("_name", nv),
            ("_file", fv),
            ("_const", Value::from_i48_unchecked(if is_const { 1 } else { 0 })),
            ("_xsub", Value::from_i48_unchecked(if is_xsub { 1 } else { 0 })),
        ],
    )
}

#[cold]
#[inline(never)]
fn b_cv_state(vm: &mut Vm, self_val: Value) -> (String, String, bool, bool) {
    let pkg_str = b_self_field(vm, self_val, "_pkg")
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_else(|| "main".to_owned());
    let name_str = b_self_field(vm, self_val, "_name")
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let cid_i64 = b_self_field(vm, self_val, "_cid")
        .map(|v| v.to_i64(&vm.heap))
        .unwrap_or(-1);
    let pkg_sym = vm.interner.intern(&pkg_str);
    let stash_anon = vm.is_stash_anonymized(pkg_sym);
    let is_intrinsically_anon = name_str.is_empty()
        || name_str == "__ANON__"
        || name_str.starts_with("__ANON__");
    if is_intrinsically_anon {
        return (pkg_str, "__ANON__".to_owned(), true, stash_anon);
    }
    let name_sym = vm.interner.intern(&name_str);
    let attached = !stash_anon
        && vm.find_sub_in_pkg(pkg_sym, name_sym).is_some_and(|live| {
            live.as_heap().is_some_and(|lid| lid.0 as i64 == cid_i64)
        });
    if attached {
        (pkg_str, name_str, false, false)
    } else {
        (pkg_str, "__ANON__".to_owned(), true, stash_anon)
    }
}

#[cold]
#[inline(never)]
fn b_svref_2object(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(b_make_special(vm));
    };
    if let Some(id) = v.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::Closure { func_id, package, .. }) => {
                let (fid, pkg) = (*func_id, *package);
                return Ok(b_make_cv(vm, id, fid, pkg));
            }
            Some(HeapObj::Glob(g)) => {
                let pkg_str = vm.interner.resolve(g.package).to_owned();
                let name_str = vm.interner.resolve(g.name).to_owned();
                return Ok(b_make_gv(vm, &pkg_str, &name_str, Some(id)));
            }
            Some(HeapObj::Ref(tid)) => {
                let tid = *tid;
                match vm.heap.get(tid) {
                    Some(HeapObj::Glob(g)) => {
                        let pkg_str = vm.interner.resolve(g.package).to_owned();
                        let name_str = vm.interner.resolve(g.name).to_owned();
                        return Ok(b_make_gv(vm, &pkg_str, &name_str, Some(tid)));
                    }
                    Some(HeapObj::Closure { func_id, package, .. }) => {
                        let (fid, pkg) = (*func_id, *package);
                        return Ok(b_make_cv(vm, tid, fid, pkg));
                    }
                    Some(HeapObj::Hash(_)) => {
                        let sname = vm
                            .stash_hash_pkg(tid)
                            .map(|p| {
                                if vm.is_stash_anonymized(p) {
                                    "__ANON__".to_owned()
                                } else {
                                    vm.interner.resolve(p).to_owned()
                                }
                            })
                            .unwrap_or_default();
                        return Ok(b_make_hv(vm, &sname));
                    }
                    Some(HeapObj::Array(_)) => {
                        return Ok(b_make_blessed_hash(
                            vm,
                            "B::AV",
                            &[("_id", Value::from_i48_unchecked(tid.0 as i64))],
                        ));
                    }
                    Some(HeapObj::Io(_)) => {
                        return Ok(b_make_blessed_hash(
                            vm,
                            "B::IO",
                            &[("_id", Value::from_i48_unchecked(tid.0 as i64))],
                        ));
                    }
                    Some(HeapObj::Regex(_)) => {
                        return Ok(b_make_blessed_hash(
                            vm,
                            "B::REGEXP",
                            &[("_id", Value::from_i48_unchecked(tid.0 as i64))],
                        ));
                    }
                    Some(HeapObj::ScalarCell(inner)) => {
                        let inner = *inner;
                        if let Some(inner_id) = inner.as_heap() {
                            match vm.heap.get(inner_id) {
                                Some(HeapObj::Glob(g)) => {
                                    let pkg_str = vm.interner.resolve(g.package).to_owned();
                                    let name_str = vm.interner.resolve(g.name).to_owned();
                                    return Ok(b_make_gv(vm, &pkg_str, &name_str, Some(inner_id)));
                                }
                                Some(HeapObj::Closure { func_id, package, .. }) => {
                                    let (fid, pkg) = (*func_id, *package);
                                    return Ok(b_make_cv(vm, inner_id, fid, pkg));
                                }
                                Some(HeapObj::Io(_)) => {
                                    return Ok(b_make_blessed_hash(
                                        vm,
                                        "B::IO",
                                        &[("_id", Value::from_i48_unchecked(inner_id.0 as i64))],
                                    ));
                                }
                                _ => {}
                            }
                        }
                        let cls = if inner.as_exact_int(&vm.heap).is_some() {
                            "B::IV"
                        } else if inner.is_float() {
                            "B::NV"
                        } else if inner.as_ref_target(&vm.heap).is_some() {
                            "B::RV"
                        } else if inner.is_defined(&vm.heap) {
                            "B::PV"
                        } else {
                            "B::NULL"
                        };
                        return Ok(b_make_blessed_hash(
                            vm,
                            cls,
                            &[("_id", Value::from_i48_unchecked(tid.0 as i64))],
                        ));
                    }
                    Some(HeapObj::Str(_)) => {
                        return Ok(b_make_blessed_hash(
                            vm,
                            "B::PV",
                            &[("_id", Value::from_i48_unchecked(tid.0 as i64))],
                        ));
                    }
                    _ => {
                        return Ok(b_make_blessed_hash(
                            vm,
                            "B::SV",
                            &[("_id", Value::from_i48_unchecked(tid.0 as i64))],
                        ));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(b_make_blessed_hash(vm, "B::SV", &[]))
}

#[cold]
#[inline(never)]
fn b_gv_flags(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(Value::ZERO);
    };
    let pkg_str = b_self_field(vm, self_val, "_pkg")
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let name_str = b_self_field(vm, self_val, "_name")
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let pkg_sym = vm.interner.intern(&pkg_str);
    let name_sym = vm.interner.intern(&name_str);
    let mut flags = 0i64;
    if vm.imported_cvs.contains(&(pkg_sym, name_sym)) {
        flags |= B_GVF_IMPORTED_CV;
    }
    Ok(Value::from_i48_unchecked(flags))
}

#[cold]
#[inline(never)]
fn b_gv_name(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(vm.heap.alloc_str_val(""));
    };
    let s = b_self_field(vm, self_val, "_name")
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    Ok(vm.heap.alloc_str(s))
}

#[cold]
#[inline(never)]
fn b_gv_stash(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(b_make_special(vm));
    };
    let pkg_str = b_self_field(vm, self_val, "_pkg")
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_else(|| "__ANON__".to_owned());
    let pkg_sym = vm.interner.intern(&pkg_str);
    if vm.is_stash_anonymized(pkg_sym) {
        return Ok(b_make_hv(vm, "__ANON__"));
    }
    Ok(b_make_hv(vm, &pkg_str))
}

#[cold]
#[inline(never)]
fn b_gv_cv(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(b_make_special(vm));
    };
    let gid_i64 = b_self_field(vm, self_val, "_gid")
        .map(|v| v.to_i64(&vm.heap))
        .unwrap_or(-1);
    if gid_i64 >= 0 {
        if let Some(HeapObj::Glob(g)) = vm.heap.get(GcId(gid_i64 as u32)) {
            if let Some(cv) = g.code {
                if let Some(cid) = cv.as_heap() {
                    if let Some(HeapObj::Closure { func_id, package, .. }) = vm.heap.get(cid) {
                        let (fid, pkg) = (*func_id, *package);
                        return Ok(b_make_cv(vm, cid, fid, pkg));
                    }
                }
            }
        }
    }
    Ok(b_make_special(vm))
}

#[cold]
#[inline(never)]
fn b_gv_egv(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    vm.heap.retain(v);
    Ok(v)
}

#[cold]
#[inline(never)]
fn b_gv_is_gp(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn b_cv_gv(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(b_make_special(vm));
    };
    let (pkg_str, gv_name, is_anon, stash_anon) = b_cv_state(vm, self_val);
    let stash_name = if stash_anon {
        "__ANON__".to_owned()
    } else {
        pkg_str
    };
    let final_name = if is_anon { "__ANON__".to_owned() } else { gv_name };
    Ok(b_make_gv(vm, &stash_name, &final_name, None))
}

#[cold]
#[inline(never)]
fn b_cv_flags(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(Value::ZERO);
    };
    let (_, _, is_anon, _) = b_cv_state(vm, self_val);
    let mut flags = 0i64;
    if is_anon {
        flags |= B_CVF_ANON;
    }
    if b_self_field(vm, self_val, "_const").map_or(false, |v| v.to_i64(&vm.heap) != 0) {
        flags |= B_CVF_CONST;
    }
    if b_self_field(vm, self_val, "_xsub").map_or(false, |v| v.to_i64(&vm.heap) != 0) {
        flags |= B_CVF_ISXSUB;
    }
    Ok(Value::from_i48_unchecked(flags))
}

#[cold]
#[inline(never)]
fn b_cv_stash(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(b_make_special(vm));
    };
    let (pkg_str, _, _, stash_anon) = b_cv_state(vm, self_val);
    if stash_anon {
        return Ok(b_make_special(vm));
    }
    Ok(b_make_hv(vm, &pkg_str))
}

#[cold]
#[inline(never)]
fn b_cv_file(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(vm.heap.alloc_str_val(""));
    };
    let f = b_self_field(vm, self_val, "_file")
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    Ok(vm.heap.alloc_str(f))
}

#[cold]
#[inline(never)]
fn b_cv_root(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(b_make_blessed_hash(vm, "B::OP", &[]))
}

#[cold]
#[inline(never)]
fn b_hv_name(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(vm.heap.alloc_str_val(""));
    };
    let s = b_self_field(vm, self_val, "_name")
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    Ok(vm.heap.alloc_str(s))
}

#[cold]
#[inline(never)]
fn b_sv_refcnt(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(Value::ONE);
    };
    if let Some(id_v) = b_self_field(vm, self_val, "_id")
        .or_else(|| b_self_field(vm, self_val, "_cid"))
        .or_else(|| b_self_field(vm, self_val, "_gid"))
    {
        let raw = id_v.to_i64(&vm.heap);
        if raw >= 0 {
            if let Some(slot) = vm.heap.slot(GcId(raw as u32)) {
                return Ok(Value::from_i48_unchecked(slot.header.rc as i64));
            }
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn b_sv_flags(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ZERO)
}

#[cold]
#[inline(never)]
fn b_class(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(vm.heap.alloc_str_val(""));
    };
    let name = v
        .as_blessable_or_target(&vm.heap)
        .and_then(|tid| vm.heap.blessed(tid))
        .map(|p| vm.interner.resolve(p).to_owned())
        .unwrap_or_default();
    let short = name.rsplit("::").next().unwrap_or(&name);
    Ok(vm.heap.alloc_str(short.to_owned()))
}

#[cold]
#[inline(never)]
fn b_sv_undef(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(b_make_special(vm))
}

#[cold]
#[inline(never)]
fn b_walkoptree(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::UNDEF)
}

// =========================================================================
// Filter::Util::Call (source filter interface)
// =========================================================================

enum FilterSource {
    RawLines(VecDeque<String>),
    IncFilter {
        fh_lines: VecDeque<String>,
        code: Value,
        state: Option<Value>,
    },
    IncGenerator {
        code: Value,
        state: Option<Value>,
        eof: bool,
    },
}

struct FilterLayer {
    id: u64,
    callback: Value,
    pending: String,
    eof: bool,
}

struct FilterStream {
    source: FilterSource,
    base_pending: String,
    base_eof: bool,
    inc_residual_flush: bool,
    layers: Vec<FilterLayer>,
    /// Index of the filter layer currently executing (`layers.len()` when
    /// pulling from the top of the stack; decremented as each layer calls
    /// `filter_read` to pull from the layer immediately below it).
    active_depth: usize,
    next_layer_id: u64,
}

#[cold]
#[inline(never)]
fn split_lines_deque(source: &str) -> VecDeque<String> {
    if source.is_empty() {
        return VecDeque::new();
    }
    source.split_inclusive('\n').map(|s| s.to_owned()).collect()
}

#[cold]
#[inline(never)]
fn filter_release_stream(vm: &mut Vm, stream: FilterStream) {
    match stream.source {
        FilterSource::RawLines(_) => {}
        FilterSource::IncFilter { code, state, .. }
        | FilterSource::IncGenerator { code, state, .. } => {
            vm.heap.release(code);
            if let Some(st) = state {
                vm.heap.release(st);
            }
        }
    }
    for layer in stream.layers {
        vm.heap.release(layer.callback);
    }
}

/// Push a new source filter stream backed by raw remaining source text.
#[cold]
#[inline(never)]
pub fn filter_util_push_stream(vm: &mut Vm, remaining_source: String) {
    let lines = split_lines_deque(&remaining_source);
    let base_eof = lines.is_empty();
    let inc_residual_flush = lines.len() > 1 && !remaining_source.contains("BEGIN");
    let stream = FilterStream {
        source: FilterSource::RawLines(lines),
        base_pending: String::new(),
        base_eof,
        inc_residual_flush,
        layers: Vec::new(),
        active_depth: 0,
        next_layer_id: 1,
    };
    vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS)
        .push(stream);
}

/// Populate the raw remaining source on the topmost filter stream (used when a `BEGIN`
/// block loads `Filter::Util::Call` and calls `filter_add` dynamically).
#[cold]
#[inline(never)]
pub fn filter_util_set_stream_source(vm: &mut Vm, remaining_source: &str) {
    let lines = split_lines_deque(remaining_source);
    let base_eof = lines.is_empty();
    let inc_residual_flush = lines.len() > 1 && !remaining_source.contains("BEGIN");
    if let Some(top) = vm
        .ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS)
        .last_mut()
    {
        top.source = FilterSource::RawLines(lines);
        top.base_pending.clear();
        top.base_eof = base_eof;
        top.inc_residual_flush = inc_residual_flush;
    }
}

/// Push a new source filter stream backed by `@INC` filehandle lines plus an
/// optional upstream `@INC` filter coderef and state value.
#[cold]
#[inline(never)]
pub fn filter_util_push_inc_stream(
    vm: &mut Vm,
    fh_lines: Vec<String>,
    filter_code: Option<Value>,
    state: Option<Value>,
) {
    let deque: VecDeque<String> = fh_lines.into_iter().collect();
    let base_eof = deque.is_empty();
    let source = if let Some(code) = filter_code {
        vm.heap.retain(code);
        if let Some(st) = state {
            vm.heap.retain(st);
        }
        FilterSource::IncFilter {
            fh_lines: deque,
            code,
            state,
        }
    } else {
        FilterSource::RawLines(deque)
    };
    let stream = FilterStream {
        source,
        base_pending: String::new(),
        base_eof,
        inc_residual_flush: false,
        layers: Vec::new(),
        active_depth: 0,
        next_layer_id: 1,
    };
    vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS)
        .push(stream);
}

/// Push a new source filter stream backed by an `@INC` generator coderef.
#[cold]
#[inline(never)]
pub fn filter_util_push_inc_generator(vm: &mut Vm, gen_code: Value, state: Option<Value>) {
    vm.heap.retain(gen_code);
    if let Some(st) = state {
        vm.heap.retain(st);
    }
    let stream = FilterStream {
        source: FilterSource::IncGenerator {
            code: gen_code,
            state,
            eof: false,
        },
        base_pending: String::new(),
        base_eof: false,
        inc_residual_flush: false,
        layers: Vec::new(),
        active_depth: 0,
        next_layer_id: 1,
    };
    vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS)
        .push(stream);
}

/// Pop the active source filter stream and release all retained `Value`s.
#[cold]
#[inline(never)]
pub fn filter_util_pop_stream(vm: &mut Vm) {
    let popped = vm
        .ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS)
        .pop();
    if let Some(stream) = popped {
        filter_release_stream(vm, stream);
    }
}

/// Fast check whether the topmost source stream has any `Filter::Util::Call` filters installed.
#[cold]
#[inline(never)]
pub fn filter_util_has_active_filters(vm: &Vm) -> bool {
    vm.ext_state::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS)
        .and_then(|v| v.last())
        .is_some_and(|s| !s.layers.is_empty())
}

/// Extract either one line (`size == None`, up to and including the first `\n`)
/// or up to `n` characters (`size == Some(n)`) from `buf`.
#[cold]
#[inline(never)]
fn filter_take_chunk(buf: &mut String, size: Option<usize>) -> Option<String> {
    if buf.is_empty() {
        return None;
    }
    match size {
        None => {
            if let Some(nl) = buf.find('\n') {
                let tail = buf.split_off(nl + 1);
                let chunk = std::mem::replace(buf, tail);
                Some(chunk)
            } else {
                Some(std::mem::take(buf))
            }
        }
        Some(limit) => {
            if limit == 0 {
                return Some(String::new());
            }
            let mut split_byte = buf.len();
            let mut count = 0usize;
            for (idx, ch) in buf.char_indices() {
                if count == limit {
                    split_byte = idx;
                    break;
                }
                count += 1;
                split_byte = idx + ch.len_utf8();
            }
            let tail = buf.split_off(split_byte);
            let chunk = std::mem::replace(buf, tail);
            Some(chunk)
        }
    }
}

/// Refill base pending buffer (layer 0) from `FilterSource` by at least one chunk.
/// Preserves caller's `$_` around any upstream `@INC` coderef invocation.
#[cold]
#[inline(never)]
fn filter_refill_base(vm: &mut Vm) -> VmResult<bool> {
    enum BaseAction {
        Done(bool),
        RunIncFilter {
            line: String,
            code: Value,
            state: Option<Value>,
        },
        RunIncGen {
            code: Value,
            state: Option<Value>,
        },
    }

    loop {
        let action = {
            let stack = vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS);
            let Some(stream) = stack.last_mut() else {
                return Ok(false);
            };
            if stream.base_eof {
                BaseAction::Done(false)
            } else {
                match &mut stream.source {
                    FilterSource::RawLines(lines) => {
                        if let Some(line) = lines.pop_front() {
                            stream.base_pending.push_str(&line);
                            if lines.is_empty() {
                                stream.base_eof = true;
                            }
                            BaseAction::Done(true)
                        } else {
                            stream.base_eof = true;
                            BaseAction::Done(false)
                        }
                    }
                    FilterSource::IncFilter {
                        fh_lines,
                        code,
                        state,
                    } => {
                        if let Some(line) = fh_lines.pop_front() {
                            let c = *code;
                            let s = *state;
                            BaseAction::RunIncFilter {
                                line,
                                code: c,
                                state: s,
                            }
                        } else {
                            stream.base_eof = true;
                            BaseAction::Done(false)
                        }
                    }
                    FilterSource::IncGenerator { code, state, eof } => {
                        if *eof {
                            stream.base_eof = true;
                            BaseAction::Done(false)
                        } else {
                            BaseAction::RunIncGen {
                                code: *code,
                                state: *state,
                            }
                        }
                    }
                }
            }
        };

        match action {
            BaseAction::Done(got) => return Ok(got),
            BaseAction::RunIncFilter { line, code, state } => {
                let lv = vm.heap.alloc_str(line);
                let saved_topic = vm.localize_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE, lv);
                vm.heap.release(lv);
                let mut call_args = vec![Value::ZERO];
                if let Some(st) = state {
                    vm.heap.retain(st);
                    call_args.push(st);
                }
                vm.heap.retain(code);
                let res = vm.call_value(code, call_args, Context::Scalar);
                vm.heap.release(code);
                let rv = match res {
                    Ok(v) => v,
                    Err(e) => {
                        vm.restore_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE, saved_topic);
                        return Err(e);
                    }
                };
                let keep = !rv.is_defined(&vm.heap) || rv.is_truthy(&vm.heap);
                vm.heap.release(rv);
                let produced = if keep {
                    let cur = vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
                    if cur.is_defined(&vm.heap) {
                        Some(cur.to_perl_string(&vm.heap, &vm.interner).into_owned())
                    } else {
                        Some(String::new())
                    }
                } else {
                    None
                };
                vm.restore_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE, saved_topic);

                let has_data = {
                    let stack = vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS);
                    let Some(stream) = stack.last_mut() else {
                        return Ok(false);
                    };
                    match produced {
                        Some(chunk) => {
                            stream.base_pending.push_str(&chunk);
                            if !stream.base_pending.is_empty() {
                                Some(true)
                            } else {
                                None
                            }
                        }
                        None => {
                            stream.base_eof = true;
                            Some(false)
                        }
                    }
                };
                if let Some(done) = has_data {
                    return Ok(done);
                }
            }
            BaseAction::RunIncGen { code, state } => {
                let empty = Value::from_small_str("").unwrap_or(Value::UNDEF);
                let saved_topic = vm.localize_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE, empty);
                let mut call_args = vec![Value::ZERO];
                if let Some(st) = state {
                    vm.heap.retain(st);
                    call_args.push(st);
                }
                vm.heap.retain(code);
                let res = vm.call_value(code, call_args, Context::Scalar);
                vm.heap.release(code);
                let rv = match res {
                    Ok(v) => v,
                    Err(e) => {
                        vm.restore_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE, saved_topic);
                        return Err(e);
                    }
                };
                let keep = rv.is_truthy(&vm.heap);
                vm.heap.release(rv);
                let produced = if keep {
                    let cur = vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
                    if cur.is_defined(&vm.heap) {
                        Some(cur.to_perl_string(&vm.heap, &vm.interner).into_owned())
                    } else {
                        Some(String::new())
                    }
                } else {
                    None
                };
                vm.restore_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE, saved_topic);

                let has_data = {
                    let stack = vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS);
                    let Some(stream) = stack.last_mut() else {
                        return Ok(false);
                    };
                    match produced {
                        Some(chunk) => {
                            stream.base_pending.push_str(&chunk);
                            if !stream.base_pending.is_empty() {
                                Some(true)
                            } else {
                                None
                            }
                        }
                        None => {
                            if let FilterSource::IncGenerator { eof, .. } = &mut stream.source {
                                *eof = true;
                            }
                            stream.base_eof = true;
                            Some(false)
                        }
                    }
                };
                if let Some(done) = has_data {
                    return Ok(done);
                }
            }
        }
    }
}

/// Invoke a single `Filter::Util::Call` layer callback (`CODE` ref or object with `->filter()`).
#[cold]
#[inline(never)]
fn filter_invoke_callback(vm: &mut Vm, cb: Value) -> VmResult<i64> {
    let blessed_pkg = cb
        .as_heap()
        .and_then(|id| vm.heap.blessed(id))
        .or_else(|| {
            cb.as_ref_target(&vm.heap)
                .and_then(|tid| vm.heap.blessed(tid))
        });
    let res = if let Some(pkg) = blessed_pkg {
        if let Some(method) = attributes_find_mro_method(vm, pkg, "filter") {
            vm.heap.retain(cb);
            vm.heap.retain(method);
            let r = vm.call_value(method, vec![cb], Context::Scalar);
            vm.heap.release(method);
            r
        } else {
            return Err(vm.err_at_cur("Can't locate object method \"filter\""));
        }
    } else if let Some(code_val) = cb.as_heap().and_then(|id| match vm.heap.get(id) {
        Some(HeapObj::Closure { .. }) => Some(cb),
        Some(HeapObj::Ref(tid))
            if matches!(vm.heap.get(*tid), Some(HeapObj::Closure { .. })) =>
        {
            Some(Value::from_heap(*tid))
        }
        _ => None,
    }) {
        vm.heap.retain(code_val);
        let r = vm.call_value(code_val, Vec::new(), Context::Scalar);
        vm.heap.release(code_val);
        r
    } else {
        return Err(vm.err_at_cur("Filter::Util::Call callback is not a CODE ref or object"));
    };
    let rv = res?;
    let status = rv.to_i64(&vm.heap);
    vm.heap.release(rv);
    Ok(status)
}

/// Read one chunk (`size == None` => 1 line, `size == Some(n)` => up to `n` chars)
/// from layer `depth` (`0` = base source, `k > 0` = `layers[k - 1]`).
#[cold]
#[inline(never)]
fn filter_read_at_depth(
    vm: &mut Vm,
    depth: usize,
    size: Option<usize>,
) -> VmResult<(i64, Option<String>)> {
    if depth == 0 {
        loop {
            let taken = {
                let stack = vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS);
                if let Some(stream) = stack.last_mut() {
                    if let Some(size_n) = size {
                        if !stream.base_pending.is_empty() {
                            let chunk = filter_take_chunk(&mut stream.base_pending, Some(size_n));
                            if !stream.base_pending.is_empty() {
                                stream.inc_residual_flush = true;
                            }
                            (chunk, false)
                        } else {
                            (None, stream.base_eof)
                        }
                    } else if stream.base_pending.contains('\n')
                        || (!stream.base_pending.is_empty() && stream.base_eof)
                    {
                        let chunk = filter_take_chunk(&mut stream.base_pending, None);
                        if !stream.base_pending.is_empty() {
                            stream.inc_residual_flush = true;
                        }
                        (chunk, false)
                    } else {
                        (None, stream.base_eof)
                    }
                } else {
                    (None, true)
                }
            };
            if let Some(chunk) = taken.0 {
                let status = if chunk.is_empty() { 0 } else { chunk.len() as i64 };
                return Ok((status, Some(chunk)));
            }
            if taken.1 {
                let flush_empty = {
                    let stack = vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS);
                    if let Some(stream) = stack.last_mut() {
                        if stream.inc_residual_flush {
                            stream.inc_residual_flush = false;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                };
                if flush_empty {
                    return Ok((1, Some(String::new())));
                }
                return Ok((0, None));
            }
            let got = filter_refill_base(vm)?;
            if !got {
                // Flush any remaining partial line without trailing '\n'
                let (tail, flush_empty) = {
                    let stack = vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS);
                    if let Some(stream) = stack.last_mut() {
                        let t = filter_take_chunk(&mut stream.base_pending, size);
                        if t.is_some() {
                            (t, false)
                        } else if stream.inc_residual_flush {
                            stream.inc_residual_flush = false;
                            (None, true)
                        } else {
                            (None, false)
                        }
                    } else {
                        (None, false)
                    }
                };
                if let Some(chunk) = tail {
                    let status = if chunk.is_empty() { 0 } else { chunk.len() as i64 };
                    return Ok((status, Some(chunk)));
                }
                if flush_empty {
                    return Ok((1, Some(String::new())));
                }
                return Ok((0, None));
            }
        }
    }

    let layer_idx = depth - 1;
    loop {
        let ready = {
            let stack = vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS);
            if let Some(stream) = stack.last_mut() {
                if let Some(layer) = stream.layers.get_mut(layer_idx) {
                    if let Some(size_n) = size {
                        if !layer.pending.is_empty() {
                            Ok(filter_take_chunk(&mut layer.pending, Some(size_n)))
                        } else if layer.eof {
                            Err(0i64)
                        } else {
                            Ok(None)
                        }
                    } else if layer.pending.contains('\n') || (!layer.pending.is_empty() && layer.eof) {
                        Ok(filter_take_chunk(&mut layer.pending, None))
                    } else if layer.eof {
                        Err(0i64)
                    } else {
                        Ok(None)
                    }
                } else {
                    Err(-2i64)
                }
            } else {
                Err(0i64)
            }
        };

        match ready {
            Ok(Some(chunk)) => {
                let status = if chunk.is_empty() { 0 } else { chunk.len() as i64 };
                return Ok((status, Some(chunk)));
            }
            Err(0) => return Ok((0, None)),
            Err(-2) => return filter_read_at_depth(vm, layer_idx, size),
            Err(code) => return Ok((code, None)),
            Ok(None) => {}
        }

        // Pull next chunk from `layers[layer_idx]` with `active_depth = layer_idx`
        // so that `filter_read()` inside the callback reads from `layer_idx` (upstream).
        let (cb, layer_id, prev_depth) = {
            let stack = vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS);
            let triple = stack.last_mut().and_then(|stream| {
                let layer = stream.layers.get(layer_idx)?;
                let cb = layer.callback;
                let lid = layer.id;
                let pd = stream.active_depth;
                stream.active_depth = layer_idx;
                Some((cb, lid, pd))
            });
            match triple {
                Some(t) => t,
                None => return Ok((0, None)),
            }
        };

        let empty = Value::from_small_str("").unwrap_or(Value::UNDEF);
        let saved_topic = vm.localize_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE, empty);

        let call_res = filter_invoke_callback(vm, cb);

        let produced = {
            let cur = vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
            if cur.is_defined(&vm.heap) {
                cur.to_perl_string(&vm.heap, &vm.interner).into_owned()
            } else {
                String::new()
            }
        };
        vm.restore_global_scalar_for_scope(SymId::MAIN, SymId::UNDERSCORE, saved_topic);

        // Restore `active_depth` even on error
        if let Some(stream) = vm
            .ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS)
            .last_mut()
        {
            stream.active_depth = prev_depth.min(stream.layers.len());
        }

        let status = call_res?;
        if status < 0 {
            return Ok((status, None));
        }

        let (after_eof, deleted_self) = {
            let stack = vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS);
            if let Some(stream) = stack.last_mut() {
                if let Some(layer) = stream.layers.iter_mut().find(|l| l.id == layer_id) {
                    if !produced.is_empty() {
                        layer.pending.push_str(&produced);
                    }
                    if status == 0 {
                        layer.eof = true;
                    }
                    (layer.eof && layer.pending.is_empty(), false)
                } else {
                    // Filter removed itself via `filter_del()` during invocation;
                    // deliver any text it already placed in `$_` to its upstream layer.
                    if !produced.is_empty() {
                        if layer_idx == 0 {
                            stream.base_pending.insert_str(0, &produced);
                        } else if let Some(prev_l) = stream.layers.get_mut(layer_idx - 1) {
                            prev_l.pending.insert_str(0, &produced);
                        }
                    }
                    (false, true)
                }
            } else {
                (true, false)
            }
        };
        if after_eof {
            return Ok((0, None));
        }
        // If this layer deleted itself via `filter_del()`, fall through to its upstream.
        if deleted_self {
            return filter_read_at_depth(vm, layer_idx, size);
        }
    }
}

/// Pull a single filtered line (`size == None`) or up to `size` chars through
/// the topmost filter stack of the active stream.
#[cold]
#[inline(never)]
pub fn filter_util_read_chunk(vm: &mut Vm, size: Option<usize>) -> VmResult<Option<String>> {
    let top_depth = {
        let stack = vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS);
        stack.last_mut().map(|stream| {
            let d = stream.layers.len();
            stream.active_depth = d;
            d
        })
    };
    let Some(depth) = top_depth else {
        return Ok(None);
    };
    let (status, chunk) = filter_read_at_depth(vm, depth, size)?;
    if status < 0 {
        return Err(vm.err_at_cur("Source filter returned error"));
    }
    Ok(chunk)
}

/// Drain the entire remaining stream through all active `Filter::Util::Call` layers
/// and return the concatenated filtered Perl source string.
#[cold]
#[inline(never)]
pub fn filter_util_drain_filtered(vm: &mut Vm) -> VmResult<String> {
    let mut out = String::new();
    for _ in 0..1_000_000 {
        match filter_util_read_chunk(vm, None)? {
            Some(chunk) => out.push_str(&chunk),
            None => break,
        }
    }
    Ok(out)
}

#[cold]
#[inline(never)]
fn filter_util_add(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cb = args.first().copied().unwrap_or(Value::UNDEF);
    if !cb.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    vm.heap.retain(cb);
    {
        let stack = vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS);
        if stack.is_empty() {
            stack.push(FilterStream {
                source: FilterSource::RawLines(VecDeque::new()),
                base_pending: String::new(),
                base_eof: true,
                inc_residual_flush: false,
                layers: Vec::new(),
                active_depth: 0,
                next_layer_id: 1,
            });
        }
        if let Some(stream) = stack.last_mut() {
            let lid = stream.next_layer_id;
            stream.next_layer_id = lid.wrapping_add(1);
            stream.layers.push(FilterLayer {
                id: lid,
                callback: cb,
                pending: String::new(),
                eof: false,
            });
            stream.active_depth = stream.layers.len();
        }
    }
    vm.heap.retain(cb);
    Ok(cb)
}

#[cold]
#[inline(never)]
fn filter_util_del(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let removed = {
        let stack = vm.ext_state_mut::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS);
        stack.last_mut().and_then(|stream| {
            if stream.layers.is_empty() {
                return None;
            }
            let idx = if stream.active_depth < stream.layers.len() {
                stream.active_depth
            } else {
                stream.layers.len() - 1
            };
            let layer = stream.layers.remove(idx);
            if stream.active_depth > stream.layers.len() {
                stream.active_depth = stream.layers.len();
            }
            Some(layer)
        })
    };
    if let Some(layer) = removed {
        vm.heap.release(layer.callback);
        Ok(Value::ONE)
    } else {
        Ok(Value::ZERO)
    }
}

#[cold]
#[inline(never)]
fn filter_util_read(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let size = args
        .first()
        .filter(|v| v.is_defined(&vm.heap))
        .map(|v| v.to_i64(&vm.heap))
        .filter(|&n| n > 0)
        .map(|n| n as usize);
    let depth = vm
        .ext_state::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS)
        .and_then(|v| v.last())
        .map(|s| s.active_depth);
    let Some(read_depth) = depth else {
        return Ok(Value::ZERO);
    };
    let (status, chunk_opt) = filter_read_at_depth(vm, read_depth, size)?;
    if let Some(chunk) = chunk_opt {
        let cur = vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
        let mut combined = if cur.is_defined(&vm.heap) {
            cur.to_perl_string(&vm.heap, &vm.interner).into_owned()
        } else {
            String::new()
        };
        combined.push_str(&chunk);
        let nv = vm.heap.alloc_str(combined);
        let res = vm.set_global_scalar_checked(SymId::MAIN, SymId::UNDERSCORE, nv);
        vm.heap.release(nv);
        res?;
    }
    Ok(Value::from_i48_unchecked(status))
}

#[cold]
#[inline(never)]
fn filter_util_read_exact(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let target = args
        .first()
        .filter(|v| v.is_defined(&vm.heap))
        .map(|v| v.to_i64(&vm.heap))
        .unwrap_or(0);
    if target <= 0 {
        return Ok(Value::ZERO);
    }
    let depth = vm
        .ext_state::<Vec<FilterStream>>(EXT_KEY_FILTER_UTIL_STREAMS)
        .and_then(|v| v.last())
        .map(|s| s.active_depth);
    let Some(read_depth) = depth else {
        return Ok(Value::ZERO);
    };
    let mut remaining = target as usize;
    let mut collected = String::new();
    while remaining > 0 {
        let (status, chunk_opt) = filter_read_at_depth(vm, read_depth, Some(remaining))?;
        if status < 0 {
            return Ok(Value::from_i48_unchecked(status));
        }
        let Some(chunk) = chunk_opt else {
            break;
        };
        if chunk.is_empty() {
            break;
        }
        let chars_read = chunk.chars().count();
        collected.push_str(&chunk);
        remaining = remaining.saturating_sub(chars_read);
        if status == 0 {
            break;
        }
    }
    if collected.is_empty() {
        return Ok(Value::ZERO);
    }
    let cur = vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE);
    let mut combined = if cur.is_defined(&vm.heap) {
        cur.to_perl_string(&vm.heap, &vm.interner).into_owned()
    } else {
        String::new()
    };
    let total_len = collected.len() as i64;
    combined.push_str(&collected);
    let nv = vm.heap.alloc_str(combined);
    let res = vm.set_global_scalar_checked(SymId::MAIN, SymId::UNDERSCORE, nv);
    vm.heap.release(nv);
    res?;
    Ok(Value::from_i48_unchecked(total_len))
}

// =========================================================================
// charnames (viacode / vianame / string_vianame — lazy Unicode table loader)
// =========================================================================

struct CharnamesTable {
    by_code: HashMap<u32, String>,
    by_name: HashMap<String, Vec<u32>>,
}

#[cold]
#[inline(never)]
fn algorithmic_unicode_name(cp: u32) -> Option<String> {
    if (0xAC00..=0xD7A3).contains(&cp) {
        let s = (cp - 0xAC00) as usize;
        let l = "G,GG,N,D,DD,R,M,B,BB,S,SS,,J,JJ,C,K,T,P,H".split(',').nth(s / 588).unwrap_or("");
        let v = "A,AE,YA,YAE,EO,E,YEO,YE,O,WA,WAE,OE,YO,U,WEO,WE,WI,YU,EU,YI,I".split(',').nth((s % 588) / 28).unwrap_or("");
        let t = ",G,GG,GS,N,NJ,NH,D,L,LG,LM,LB,LS,LT,LP,LH,M,B,BS,S,SS,NG,J,C,K,T,P,H".split(',').nth(s % 28).unwrap_or("");
        return Some(format!("HANGUL SYLLABLE {}{}{}", l, v, t));
    }
    if matches!(
        cp,
        0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0x20000..=0x2A6DF
            | 0x2A700..=0x2B73F
            | 0x2B740..=0x2B81F
            | 0x2B820..=0x2CEAF
            | 0x2CEB0..=0x2EBEF
            | 0x30000..=0x3134F
    ) {
        return Some(format!("CJK UNIFIED IDEOGRAPH-{:04X}", cp));
    }
    if (0x17000..=0x187F7).contains(&cp) || (0x18D00..=0x18D08).contains(&cp) {
        return Some(format!("TANGUT IDEOGRAPH-{:04X}", cp));
    }
    if (0x18B00..=0x18CD5).contains(&cp) {
        return Some(format!("KHITAN SMALL SCRIPT CHARACTER-{:04X}", cp));
    }
    if (0x1B170..=0x1B2FB).contains(&cp) {
        return Some(format!("NUSHU CHARACTER-{:04X}", cp));
    }
    None
}

#[cold]
#[inline(never)]
fn ensure_charnames_table(vm: &mut Vm) {
    if vm
        .ext_state::<Option<CharnamesTable>>(EXT_KEY_CHARNAMES_CACHE)
        .is_some_and(|c| c.is_some())
    {
        return;
    }
    let mut tbl = CharnamesTable {
        by_code: HashMap::new(),
        by_name: HashMap::new(),
    };
    let mut inc_dirs: Vec<String> = Vec::new();
    if let Some(inc_id) = vm.get_global_array_opt(SymId::MAIN, SymId::INC) {
        if let Some(HeapObj::Array(arr)) = vm.heap.get(inc_id) {
            for &v in arr {
                let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if !s.is_empty() && !s.starts_with("CODE(") && !s.starts_with("ARRAY(") {
                    inc_dirs.push(s);
                }
            }
        }
    }
    for dir in &inc_dirs {
        let ud_path = Path::new(dir).join("unicore").join("UnicodeData.txt");
        if let Some(content) = vm
            .sysops
            .read_file(&ud_path)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
        {
            for line in content.lines() {
                let mut parts = line.split(';');
                let Some(hex_s) = parts.next() else { continue };
                let Some(name_s) = parts.next() else { continue };
                if name_s.is_empty() || name_s.starts_with('<') {
                    continue;
                }
                if let Ok(cp) = u32::from_str_radix(hex_s.trim(), 16) {
                    let name = name_s.to_owned();
                    tbl.by_name.entry(name.clone()).or_insert_with(|| vec![cp]);
                    tbl.by_code.insert(cp, name);
                }
            }
            let na_path = Path::new(dir).join("unicore").join("NameAliases.txt");
            if let Some(na) = vm
                .sysops
                .read_file(&na_path)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
            {
                for line in na.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let mut parts = line.split(';');
                    let Some(hex_s) = parts.next() else { continue };
                    let Some(alias_s) = parts.next() else { continue };
                    let kind_s = parts.next().unwrap_or("");
                    if let Ok(cp) = u32::from_str_radix(hex_s.trim(), 16) {
                        let alias = alias_s.trim().to_owned();
                        tbl.by_name.entry(alias.clone()).or_insert_with(|| vec![cp]);
                        if matches!(kind_s.trim(), "correction" | "control") {
                            tbl.by_code.entry(cp).or_insert(alias);
                        }
                    }
                }
            }
            let ns_path = Path::new(dir).join("unicore").join("NamedSequences.txt");
            if let Some(ns) = vm
                .sysops
                .read_file(&ns_path)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
            {
                for line in ns.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    if let Some((name_s, cps_s)) = line.split_once(';') {
                        let cps: Vec<u32> = cps_s
                            .split_ascii_whitespace()
                            .filter_map(|h| u32::from_str_radix(h, 16).ok())
                            .collect();
                        if !cps.is_empty() {
                            tbl.by_name.entry(name_s.trim().to_owned()).or_insert(cps);
                        }
                    }
                }
            }
            break;
        }
    }
    *vm.ext_state_mut::<Option<CharnamesTable>>(EXT_KEY_CHARNAMES_CACHE) = Some(tbl);
}

#[cold]
#[inline(never)]
fn parse_charnames_cp(vm: &Vm, v: Value) -> Option<u32> {
    if !v.is_defined(&vm.heap) {
        return None;
    }
    if let Some(i) = v.as_exact_int(&vm.heap) {
        return u32::try_from(i).ok().filter(|&cp| cp <= 0x10FFFF);
    }
    let s = v.to_perl_string(&vm.heap, &vm.interner);
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).or_else(|| t.strip_prefix("U+")).or_else(|| t.strip_prefix("u+")) {
        u32::from_str_radix(hex, 16).ok().filter(|&cp| cp <= 0x10FFFF)
    } else if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        t.parse::<u32>().ok().filter(|&cp| cp <= 0x10FFFF)
    } else {
        let f = v.to_f64(&vm.heap);
        if f.is_finite() && f >= 0.0 && f <= 0x10FFFF as f64 {
            Some(f as u32)
        } else {
            None
        }
    }
}

#[cold]
#[inline(never)]
fn charnames_viacode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(cp) = parse_charnames_cp(vm, v) else {
        return Ok(Value::UNDEF);
    };
    ensure_charnames_table(vm);
    let found = vm
        .ext_state::<Option<CharnamesTable>>(EXT_KEY_CHARNAMES_CACHE)
        .and_then(|c| c.as_ref())
        .and_then(|t| t.by_code.get(&cp).cloned());
    if let Some(name) = found.or_else(|| algorithmic_unicode_name(cp)) {
        return Ok(vm.heap.alloc_str(name));
    }
    Ok(vm.heap.alloc_str(format!("U+{:04X}", cp)))
}

#[cold]
#[inline(never)]
fn lookup_charnames_cps(vm: &mut Vm, raw_name: &str) -> Option<Vec<u32>> {
    let name = raw_name.trim();
    if let Some(hex) = name.strip_prefix("U+").or_else(|| name.strip_prefix("u+")) {
        if let Ok(cp) = u32::from_str_radix(hex, 16) {
            if cp <= 0x10FFFF {
                return Some(vec![cp]);
            }
        }
    }
    if let Some(hex) = name.strip_prefix("CJK UNIFIED IDEOGRAPH-") {
        if let Ok(cp) = u32::from_str_radix(hex, 16) {
            if algorithmic_unicode_name(cp).as_deref() == Some(name) {
                return Some(vec![cp]);
            }
        }
    }
    ensure_charnames_table(vm);
    vm.ext_state::<Option<CharnamesTable>>(EXT_KEY_CHARNAMES_CACHE)
        .and_then(|c| c.as_ref())
        .and_then(|t| t.by_name.get(name).cloned())
}

#[cold]
#[inline(never)]
fn charnames_vianame(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    if !v.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    let name = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
    if let Some(cps) = lookup_charnames_cps(vm, &name) {
        if cps.len() == 1 {
            return Ok(Value::from_i48_unchecked(cps[0] as i64));
        }
    }
    Ok(Value::UNDEF)
}

#[derive(Default)]
struct UniNormTable {
    ccc: HashMap<u32, u8>,
    canon_decomp: HashMap<u32, Vec<u32>>,
    compat_decomp: HashMap<u32, Vec<u32>>,
    exclusions: HashSet<u32>,
    singletons: HashSet<u32>,
    non_st_decomp: HashSet<u32>,
    comp_2nd: HashSet<u32>,
    composites: HashMap<(u32, u32), u32>,
}

const HANGUL_SBASE: u32 = 0xAC00;
const HANGUL_LBASE: u32 = 0x1100;
const HANGUL_VBASE: u32 = 0x1161;
const HANGUL_TBASE: u32 = 0x11A7;
const HANGUL_LCOUNT: u32 = 19;
const HANGUL_VCOUNT: u32 = 21;
const HANGUL_TCOUNT: u32 = 28;
const HANGUL_NCOUNT: u32 = HANGUL_VCOUNT * HANGUL_TCOUNT;
const HANGUL_SCOUNT: u32 = HANGUL_LCOUNT * HANGUL_NCOUNT;

#[cold]
#[inline(never)]
fn ensure_uni_norm_table(vm: &mut Vm) {
    if vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .is_some_and(|c| c.is_some())
    {
        return;
    }
    let mut tbl = UniNormTable::default();
    let mut inc_dirs: Vec<String> = Vec::new();
    if let Some(inc_id) = vm.get_global_array_opt(SymId::MAIN, SymId::INC) {
        if let Some(HeapObj::Array(arr)) = vm.heap.get(inc_id) {
            for &v in arr {
                let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if !s.is_empty() && !s.starts_with("CODE(") && !s.starts_with("ARRAY(") {
                    inc_dirs.push(s);
                }
            }
        }
    }
    for dir in &inc_dirs {
        let cc_path = Path::new(dir).join("unicore").join("CombiningClass.pl");
        let Some(cc_raw) = vm
            .sysops
            .read_file(&cc_path)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
        else {
            continue;
        };
        let mut in_table = false;
        for line in cc_raw.lines() {
            if !in_table {
                if line.starts_with("return <<") {
                    in_table = true;
                }
                continue;
            }
            if line == "END" {
                break;
            }
            let mut cols = line.split('\t');
            let Some(s_hex) = cols.next() else { continue };
            let Some(e_hex) = cols.next() else { continue };
            let Some(val_s) = cols.next() else { continue };
            let Ok(start) = u32::from_str_radix(s_hex.trim(), 16) else { continue };
            let end = if e_hex.trim().is_empty() {
                start
            } else {
                u32::from_str_radix(e_hex.trim(), 16).unwrap_or(start)
            };
            let Ok(cc) = val_s.trim().parse::<u8>() else { continue };
            if cc != 0 {
                for cp in start..=end {
                    tbl.ccc.insert(cp, cc);
                }
            }
        }
        let ex_path = Path::new(dir)
            .join("unicore")
            .join("CompositionExclusions.txt");
        if let Some(ex_raw) = vm
            .sysops
            .read_file(&ex_path)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
        {
            for line in ex_raw.lines() {
                let head = line.split('#').next().unwrap_or("").trim();
                if head.is_empty() {
                    continue;
                }
                if let Ok(cp) = u32::from_str_radix(head, 16) {
                    tbl.exclusions.insert(cp);
                }
            }
        }
        let dec_path = Path::new(dir).join("unicore").join("Decomposition.pl");
        if let Some(dec_raw) = vm
            .sysops
            .read_file(&dec_path)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
        {
            let mut in_dec = false;
            for line in dec_raw.lines() {
                if !in_dec {
                    if line.starts_with("return <<") {
                        in_dec = true;
                    }
                    continue;
                }
                if line == "END" {
                    break;
                }
                let mut cols = line.split('\t');
                let Some(s_hex) = cols.next() else { continue };
                let Some(_e_hex) = cols.next() else { continue };
                let Some(rhs) = cols.next() else { continue };
                let Ok(cp) = u32::from_str_radix(s_hex.trim(), 16) else { continue };
                let rhs = rhs.trim();
                let (is_compat, hex_part) = if rhs.starts_with('<') {
                    if let Some((_, rest)) = rhs.split_once('>') {
                        (true, rest.trim())
                    } else {
                        continue;
                    }
                } else {
                    (false, rhs)
                };
                let seq: Vec<u32> = hex_part
                    .split_whitespace()
                    .filter_map(|h| u32::from_str_radix(h, 16).ok())
                    .collect();
                if seq.is_empty() {
                    continue;
                }
                if is_compat {
                    tbl.compat_decomp.insert(cp, seq);
                } else {
                    if seq.len() == 1 {
                        tbl.singletons.insert(cp);
                    } else if seq.len() == 2 {
                        let first_cc = tbl.ccc.get(&seq[0]).copied().unwrap_or(0);
                        if first_cc != 0 {
                            tbl.non_st_decomp.insert(cp);
                        } else if !tbl.exclusions.contains(&cp) {
                            tbl.composites.insert((seq[0], seq[1]), cp);
                            tbl.comp_2nd.insert(seq[1]);
                        }
                    }
                    tbl.canon_decomp.insert(cp, seq);
                }
            }
        }
        break;
    }
    *vm.ext_state_mut::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE) = Some(tbl);
}

fn uni_norm_decompose_cp(tbl: &UniNormTable, cp: u32, compat: bool, out: &mut Vec<u32>) {
    if cp >= HANGUL_SBASE && cp < HANGUL_SBASE + HANGUL_SCOUNT {
        let s_idx = cp - HANGUL_SBASE;
        let l = HANGUL_LBASE + s_idx / HANGUL_NCOUNT;
        let v = HANGUL_VBASE + (s_idx % HANGUL_NCOUNT) / HANGUL_TCOUNT;
        let t = HANGUL_TBASE + s_idx % HANGUL_TCOUNT;
        out.push(l);
        out.push(v);
        if t != HANGUL_TBASE {
            out.push(t);
        }
        return;
    }
    let mapping = tbl
        .canon_decomp
        .get(&cp)
        .or_else(|| if compat { tbl.compat_decomp.get(&cp) } else { None });
    if let Some(seq) = mapping {
        for &sub in seq {
            uni_norm_decompose_cp(tbl, sub, compat, out);
        }
    } else {
        out.push(cp);
    }
}

fn uni_norm_reorder_cps(tbl: &UniNormTable, cps: &mut [u32]) {
    let mut i = 0;
    while i < cps.len() {
        let cc = tbl.ccc.get(&cps[i]).copied().unwrap_or(0);
        if cc == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < cps.len() && tbl.ccc.get(&cps[i]).copied().unwrap_or(0) != 0 {
            i += 1;
        }
        // Stable sort of non-starter sequence by canonical combining class.
        for a in (start + 1)..i {
            let cur = cps[a];
            let cur_cc = tbl.ccc.get(&cur).copied().unwrap_or(0);
            let mut b = a;
            while b > start && tbl.ccc.get(&cps[b - 1]).copied().unwrap_or(0) > cur_cc {
                cps[b] = cps[b - 1];
                b -= 1;
            }
            cps[b] = cur;
        }
    }
}

fn uni_norm_compose_pair(tbl: &UniNormTable, a: u32, b: u32) -> Option<u32> {
    if a >= HANGUL_LBASE
        && a < HANGUL_LBASE + HANGUL_LCOUNT
        && b >= HANGUL_VBASE
        && b < HANGUL_VBASE + HANGUL_VCOUNT
    {
        let l_idx = a - HANGUL_LBASE;
        let v_idx = b - HANGUL_VBASE;
        return Some(HANGUL_SBASE + (l_idx * HANGUL_VCOUNT + v_idx) * HANGUL_TCOUNT);
    }
    if a >= HANGUL_SBASE
        && a < HANGUL_SBASE + HANGUL_SCOUNT
        && (a - HANGUL_SBASE) % HANGUL_TCOUNT == 0
        && b > HANGUL_TBASE
        && b < HANGUL_TBASE + HANGUL_TCOUNT
    {
        return Some(a + (b - HANGUL_TBASE));
    }
    tbl.composites.get(&(a, b)).copied()
}

fn uni_norm_compose_cps(tbl: &UniNormTable, cps: &mut Vec<u32>, contiguous: bool) {
    if cps.len() < 2 {
        return;
    }
    let mut out: Vec<u32> = Vec::with_capacity(cps.len());
    let mut starter_pos: Option<usize> = None;
    let mut last_cc: u8 = 0;
    for &ch in cps.iter() {
        let cc = tbl.ccc.get(&ch).copied().unwrap_or(0);
        if let Some(sp) = starter_pos {
            let can_combine = if contiguous {
                out.len() == sp + 1 && (last_cc == 0 || last_cc < cc)
            } else {
                last_cc == 0 || last_cc < cc
            };
            if can_combine {
                if let Some(comp) = uni_norm_compose_pair(tbl, out[sp], ch) {
                    out[sp] = comp;
                    continue;
                }
            }
        }
        if cc == 0 {
            starter_pos = Some(out.len());
            last_cc = 0;
        } else {
            last_cc = cc;
        }
        out.push(ch);
    }
    *cps = out;
}

fn uni_norm_str_to_cps(s: &str) -> Vec<u32> {
    s.chars().map(|c| c as u32).collect()
}

fn uni_norm_cps_to_string(cps: &[u32]) -> String {
    let mut out = String::with_capacity(cps.len());
    for &cp in cps {
        if let Some(c) = char::from_u32(cp) {
            out.push(c);
        }
    }
    out
}

fn uni_norm_apply(vm: &mut Vm, form: &str, input: &str) -> String {
    ensure_uni_norm_table(vm);
    let tbl = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .unwrap();
    let in_cps = uni_norm_str_to_cps(input);
    let mut cps = Vec::with_capacity(in_cps.len());
    match form {
        "NFD" | "D" => {
            for &cp in &in_cps {
                uni_norm_decompose_cp(tbl, cp, false, &mut cps);
            }
            uni_norm_reorder_cps(tbl, &mut cps);
        }
        "NFKD" | "KD" => {
            for &cp in &in_cps {
                uni_norm_decompose_cp(tbl, cp, true, &mut cps);
            }
            uni_norm_reorder_cps(tbl, &mut cps);
        }
        "NFC" | "C" => {
            for &cp in &in_cps {
                uni_norm_decompose_cp(tbl, cp, false, &mut cps);
            }
            uni_norm_reorder_cps(tbl, &mut cps);
            uni_norm_compose_cps(tbl, &mut cps, false);
        }
        "NFKC" | "KC" => {
            for &cp in &in_cps {
                uni_norm_decompose_cp(tbl, cp, true, &mut cps);
            }
            uni_norm_reorder_cps(tbl, &mut cps);
            uni_norm_compose_cps(tbl, &mut cps, false);
        }
        "FCD" => {
            for &cp in &in_cps {
                uni_norm_decompose_cp(tbl, cp, false, &mut cps);
            }
            uni_norm_reorder_cps(tbl, &mut cps);
        }
        "FCC" => {
            for &cp in &in_cps {
                uni_norm_decompose_cp(tbl, cp, false, &mut cps);
            }
            uni_norm_reorder_cps(tbl, &mut cps);
            uni_norm_compose_cps(tbl, &mut cps, true);
        }
        _ => cps = in_cps,
    }
    uni_norm_cps_to_string(&cps)
}

#[cold]
#[inline(never)]
fn uni_norm_nfd(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let out = uni_norm_apply(vm, "NFD", &s);
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn uni_norm_nfc(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let out = uni_norm_apply(vm, "NFC", &s);
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn uni_norm_nfkd(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let out = uni_norm_apply(vm, "NFKD", &s);
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn uni_norm_nfkc(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let out = uni_norm_apply(vm, "NFKC", &s);
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn uni_norm_fcd(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let out = uni_norm_apply(vm, "FCD", &s);
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn uni_norm_fcc(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let out = uni_norm_apply(vm, "FCC", &s);
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn uni_norm_normalize(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let form = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let s = args
        .get(1)
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let out = uni_norm_apply(vm, &form, &s);
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn uni_norm_decompose(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let compat = args.get(1).is_some_and(|v| v.is_truthy(&vm.heap));
    ensure_uni_norm_table(vm);
    let tbl = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .unwrap();
    let mut cps = Vec::new();
    for cp in uni_norm_str_to_cps(&s) {
        uni_norm_decompose_cp(tbl, cp, compat, &mut cps);
    }
    let out = uni_norm_cps_to_string(&cps);
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn uni_norm_reorder(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    ensure_uni_norm_table(vm);
    let tbl = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .unwrap();
    let mut cps = uni_norm_str_to_cps(&s);
    uni_norm_reorder_cps(tbl, &mut cps);
    let out = uni_norm_cps_to_string(&cps);
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn uni_norm_compose(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    ensure_uni_norm_table(vm);
    let tbl = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .unwrap();
    let mut cps = uni_norm_str_to_cps(&s);
    uni_norm_compose_cps(tbl, &mut cps, false);
    let out = uni_norm_cps_to_string(&cps);
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn uni_norm_compose_contiguous(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    ensure_uni_norm_table(vm);
    let tbl = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .unwrap();
    let mut cps = uni_norm_str_to_cps(&s);
    uni_norm_compose_cps(tbl, &mut cps, true);
    let out = uni_norm_cps_to_string(&cps);
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
fn uni_norm_get_combin_class(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cp = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    if cp < 0 || cp > 0x10FFFF {
        return Ok(Value::ZERO);
    }
    ensure_uni_norm_table(vm);
    let cc = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .and_then(|t| t.ccc.get(&(cp as u32)).copied())
        .unwrap_or(0);
    Ok(Value::from_i48_unchecked(cc as i64))
}

fn uni_norm_check_form(vm: &mut Vm, form: &str, s: &str) -> Value {
    let norm = uni_norm_apply(vm, form, s);
    if norm == s {
        Value::ONE
    } else {
        vm.heap.alloc_str_slice("")
    }
}

#[cold]
#[inline(never)]
fn uni_norm_check_nfd(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    Ok(uni_norm_check_form(vm, "NFD", &s))
}

#[cold]
#[inline(never)]
fn uni_norm_check_nfc(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    Ok(uni_norm_check_form(vm, "NFC", &s))
}

#[cold]
#[inline(never)]
fn uni_norm_check_nfkd(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    Ok(uni_norm_check_form(vm, "NFKD", &s))
}

#[cold]
#[inline(never)]
fn uni_norm_check_nfkc(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    Ok(uni_norm_check_form(vm, "NFKC", &s))
}

#[cold]
#[inline(never)]
fn uni_norm_check_fcd(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    Ok(uni_norm_check_form(vm, "FCD", &s))
}

#[cold]
#[inline(never)]
fn uni_norm_check_fcc(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    Ok(uni_norm_check_form(vm, "FCC", &s))
}

#[cold]
#[inline(never)]
fn uni_norm_check(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let form = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let s = args
        .get(1)
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    Ok(uni_norm_check_form(vm, &form, &s))
}

#[cold]
#[inline(never)]
fn uni_norm_get_canon(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cp = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(-1);
    if cp < 0 || cp > 0x10FFFF {
        return Ok(Value::UNDEF);
    }
    let cp = cp as u32;
    ensure_uni_norm_table(vm);
    let tbl = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .unwrap();
    if cp >= HANGUL_SBASE && cp < HANGUL_SBASE + HANGUL_SCOUNT {
        let mut cps = Vec::new();
        uni_norm_decompose_cp(tbl, cp, false, &mut cps);
        let out = uni_norm_cps_to_string(&cps);
        return Ok(vm.heap.alloc_str(out));
    }
    if let Some(seq) = tbl.canon_decomp.get(&cp) {
        let out = uni_norm_cps_to_string(seq);
        return Ok(vm.heap.alloc_str(out));
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn uni_norm_get_compat(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cp = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(-1);
    if cp < 0 || cp > 0x10FFFF {
        return Ok(Value::UNDEF);
    }
    let cp = cp as u32;
    ensure_uni_norm_table(vm);
    let tbl = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .unwrap();
    if cp >= HANGUL_SBASE && cp < HANGUL_SBASE + HANGUL_SCOUNT {
        let mut cps = Vec::new();
        uni_norm_decompose_cp(tbl, cp, true, &mut cps);
        let out = uni_norm_cps_to_string(&cps);
        return Ok(vm.heap.alloc_str(out));
    }
    if let Some(seq) = tbl.canon_decomp.get(&cp).or_else(|| tbl.compat_decomp.get(&cp)) {
        let out = uni_norm_cps_to_string(seq);
        return Ok(vm.heap.alloc_str(out));
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn uni_norm_get_composite(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let a = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(-1);
    let b = args.get(1).map(|v| v.to_i64(&vm.heap)).unwrap_or(-1);
    if a < 0 || a > 0x10FFFF || b < 0 || b > 0x10FFFF {
        return Ok(Value::UNDEF);
    }
    ensure_uni_norm_table(vm);
    let tbl = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .unwrap();
    if let Some(c) = uni_norm_compose_pair(tbl, a as u32, b as u32) {
        return Ok(Value::from_i48_unchecked(c as i64));
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn uni_norm_is_exclusion(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cp = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(-1);
    if cp < 0 || cp > 0x10FFFF {
        return Ok(vm.heap.alloc_str_slice(""));
    }
    ensure_uni_norm_table(vm);
    let hit = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .is_some_and(|t| t.exclusions.contains(&(cp as u32)));
    Ok(if hit { Value::ONE } else { vm.heap.alloc_str_slice("") })
}

#[cold]
#[inline(never)]
fn uni_norm_is_singleton(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cp = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(-1);
    if cp < 0 || cp > 0x10FFFF {
        return Ok(vm.heap.alloc_str_slice(""));
    }
    ensure_uni_norm_table(vm);
    let hit = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .is_some_and(|t| t.singletons.contains(&(cp as u32)));
    Ok(if hit { Value::ONE } else { vm.heap.alloc_str_slice("") })
}

#[cold]
#[inline(never)]
fn uni_norm_is_non_st_decomp(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cp = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(-1);
    if cp < 0 || cp > 0x10FFFF {
        return Ok(vm.heap.alloc_str_slice(""));
    }
    ensure_uni_norm_table(vm);
    let hit = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .is_some_and(|t| t.non_st_decomp.contains(&(cp as u32)));
    Ok(if hit { Value::ONE } else { vm.heap.alloc_str_slice("") })
}

#[cold]
#[inline(never)]
fn uni_norm_is_comp_2nd(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cp = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(-1);
    if cp < 0 || cp > 0x10FFFF {
        return Ok(vm.heap.alloc_str_slice(""));
    }
    ensure_uni_norm_table(vm);
    let hit = vm
        .ext_state::<Option<UniNormTable>>(EXT_KEY_UNI_NORM_CACHE)
        .and_then(|c| c.as_ref())
        .is_some_and(|t| t.comp_2nd.contains(&(cp as u32)));
    Ok(if hit { Value::ONE } else { vm.heap.alloc_str_slice("") })
}

#[cold]
#[inline(never)]
fn charnames_string_vianame(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    if !v.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    let name = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
    if let Some(cps) = lookup_charnames_cps(vm, &name) {
        let mut s = String::new();
        for cp in cps {
            if let Some(ch) = char::from_u32(cp) {
                s.push(ch);
            }
        }
        let sv = vm.heap.alloc_str(s);
        mark_utf8_str_val(vm, sv);
        return Ok(sv);
    }
    Ok(Value::UNDEF)
}

// =========================================================================
// CLI -W (warnings_all) guard & Hash::Util::_hash_seed
// =========================================================================

#[cold]
#[inline(never)]
fn warn_all_fetch(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn warn_all_store(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if let (Some(&self_val), Some(&_new_val)) = (args.first(), args.get(1)) {
        if let Some(tid) = self_val.as_ref_target(&vm.heap) {
            let is_warn_all = vm
                .heap
                .blessed(tid)
                .map(|pkg| vm.interner.resolve(pkg) == "CORE::_WarnAll")
                .unwrap_or(false);
            if !is_warn_all || vm.is_readonly(tid) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            vm.heap.cell_set(tid, Value::ONE);
        }
    }
    // Keep underlying `$^W` raw ScalarCell truthy so VM/builtin runtime warning checks
    // remain forced ON even under `local $^W = 0; no warnings;` (Perl 5 `-W`).
    vm.set_global_scalar(SymId::MAIN, SymId::WARNING_FLAG, Value::ONE);
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
pub(crate) fn install_warnings_all_guard(vm: &mut Vm) {
    let pkg = vm.interner.intern("CORE::_WarnAll");
    let fetch_sym = vm.interner.intern("FETCH");
    if vm.find_sub_in_pkg(pkg, fetch_sym).is_none() {
        register_native(vm, pkg, "FETCH", warn_all_fetch, false);
        register_native(vm, pkg, "STORE", warn_all_store, false);
    }
    vm.warnings_all_forced = true;
    vm.set_global_scalar(SymId::MAIN, SymId::WARNING_FLAG, Value::ONE);
}

#[cold]
#[inline(never)]
fn hash_util_hash_seed(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let hex = vm
        .hash_seed_hex
        .get_or_insert_with(|| {
            crate::cli::active_hash_seed_config_for_sysops(vm.sysops.as_ref()).seed_hex
        })
        .clone();
    Ok(vm.heap.alloc_str(hex))
}

// =========================================================================
// GAP-04: Thread-group IDs & User-Defined `\p{}` Property Registry
// =========================================================================

#[allow(dead_code)]
static NEXT_THREAD_GROUP_ID: PortableAtomicU64 = PortableAtomicU64::new(1);
static NEXT_LOCK_OWNER_UID: PortableAtomicU64 = PortableAtomicU64::new(1);

#[derive(Clone)]
struct VmThreadRuntime {
    group_id: u64,
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    current_os_tid: i64,
    lock_owner_uid: u64,
    held_shared_locks: Vec<SharedId>,
    shared_store: Arc<SharedStore>,
    #[cfg(not(target_arch = "wasm32"))]
    thread_group: Arc<ThreadGroupState>,
    user_prop_registry: Arc<UserPropRegistry>,
    builtin_prop_ranges: Arc<Mutex<HashMap<String, Vec<(u32, u32)>>>>,
}

impl VmThreadRuntime {
    #[cold]
    #[inline(never)]
    fn new_root() -> Self {
        Self {
            group_id: NEXT_THREAD_GROUP_ID.fetch_add(1, Ordering::Relaxed),
            current_os_tid: 0,
            lock_owner_uid: NEXT_LOCK_OWNER_UID.fetch_add(1, Ordering::Relaxed),
            held_shared_locks: Vec::new(),
            shared_store: Arc::new(SharedStore::new()),
            #[cfg(not(target_arch = "wasm32"))]
            thread_group: Arc::new(ThreadGroupState::new()),
            user_prop_registry: Arc::new(UserPropRegistry::new()),
            builtin_prop_ranges: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cold]
    #[inline(never)]
    fn for_child(
        group_id: u64,
        tid: i64,
        shared_store: Arc<SharedStore>,
        thread_group: Arc<ThreadGroupState>,
        user_prop_registry: Arc<UserPropRegistry>,
        builtin_prop_ranges: Arc<Mutex<HashMap<String, Vec<(u32, u32)>>>>,
    ) -> Self {
        Self {
            group_id,
            current_os_tid: tid,
            lock_owner_uid: NEXT_LOCK_OWNER_UID.fetch_add(1, Ordering::Relaxed),
            held_shared_locks: Vec::new(),
            shared_store,
            thread_group,
            user_prop_registry,
            builtin_prop_ranges,
        }
    }
}

#[cold]
#[inline(never)]
fn vm_thread_runtime(vm: &mut Vm) -> &mut VmThreadRuntime {
    let slot = vm.ext_state_mut::<Option<VmThreadRuntime>>(EXT_KEY_THREAD_RUNTIME);
    if slot.is_none() {
        *slot = Some(VmThreadRuntime::new_root());
    }
    slot.as_mut().expect("VmThreadRuntime initialized")
}

#[cold]
#[inline(never)]
fn vm_thread_runtime_opt(vm: &Vm) -> Option<&VmThreadRuntime> {
    vm.ext_state::<Option<VmThreadRuntime>>(EXT_KEY_THREAD_RUNTIME)
        .and_then(|o| o.as_ref())
}

#[cold]
#[inline(never)]
#[allow(dead_code)]
pub(crate) fn current_thread_group_id(vm: &mut Vm) -> u64 {
    vm_thread_runtime(vm).group_id
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct UserPropKey {
    thread_group_id: u64,
    prop_name: String,
    folded: bool,
}

enum PropState {
    Empty,
    Defining,
    Ready(String),
    Failed,
}

struct PropEntry {
    state: Mutex<PropState>,
    #[cfg(not(target_arch = "wasm32"))]
    cv: Condvar,
}

struct PropDefineGuard {
    entry: Arc<PropEntry>,
    finished: bool,
}

impl Drop for PropDefineGuard {
    #[cold]
    #[inline(never)]
    fn drop(&mut self) {
        if !self.finished {
            let mut st = self.entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(*st, PropState::Defining) {
                *st = PropState::Failed;
            }
            #[cfg(not(target_arch = "wasm32"))]
            self.entry.cv.notify_all();
        }
    }
}

/// Thread-safe, per-key synchronized registry for Perl 5 user-defined regex properties
/// (`\p{Is*}` / `\p{In*}`), shared across a thread group and ready to be called by `src/vm.rs`.
pub(crate) struct UserPropRegistry {
    entries: Mutex<HashMap<UserPropKey, Arc<PropEntry>>>,
    deferred: Mutex<HashSet<(u64, String)>>,
}

impl UserPropRegistry {
    #[cold]
    #[inline(never)]
    pub(crate) fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            deferred: Mutex::new(HashSet::new()),
        }
    }
}

#[cold]
#[inline(never)]
#[allow(dead_code)]
pub(crate) fn format_user_prop_timeout(display_name: &str, pat: &str) -> String {
    format!(
        "Timeout waiting for another thread to define \"{}\" in regex; marked by <-- HERE in m/{} <-- HERE /\n",
        display_name, pat
    )
}

impl UserPropRegistry {
    #[cold]
    #[inline(never)]
    pub(crate) fn mark_deferred(&self, thread_group_id: u64, fq_name: &str) {
        self.deferred
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((thread_group_id, fq_name.to_owned()));
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn is_deferred(&self, thread_group_id: u64, fq_name: &str) -> bool {
        self.deferred
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&(thread_group_id, fq_name.to_owned()))
    }

    #[cold]
    #[inline(never)]
    fn entry_for(&self, key: UserPropKey) -> Arc<PropEntry> {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(map.entry(key).or_insert_with(|| {
            Arc::new(PropEntry {
                state: Mutex::new(PropState::Empty),
                #[cfg(not(target_arch = "wasm32"))]
                cv: Condvar::new(),
            })
        }))
    }

    /// Resolve a user-defined `\p{...}` property across threads with a 5-second timeout.
    /// Drops the outer map mutex immediately so independent properties (e.g. `InLongSleep`
    /// vs `InQuick`) never block one another.
    #[cold]
    #[inline(never)]
    #[allow(dead_code)]
    pub(crate) fn resolve_or_compute<F>(
        &self,
        thread_group_id: u64,
        prop_name: &str,
        display_name: &str,
        pat: &str,
        folded: bool,
        compute: F,
    ) -> Result<String, String>
    where
        F: FnOnce() -> Result<String, String>,
    {
        self.resolve_or_compute_with_timeout(
            thread_group_id,
            prop_name,
            display_name,
            pat,
            folded,
            Duration::from_secs(5),
            compute,
        )
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn resolve_or_compute_with_timeout<F>(
        &self,
        thread_group_id: u64,
        prop_name: &str,
        display_name: &str,
        pat: &str,
        folded: bool,
        #[allow(unused_variables)] timeout: Duration,
        compute: F,
    ) -> Result<String, String>
    where
        F: FnOnce() -> Result<String, String>,
    {
        let key = UserPropKey {
            thread_group_id,
            prop_name: prop_name.to_owned(),
            folded,
        };
        let entry = self.entry_for(key);

        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match &*st {
                PropState::Ready(def) => return Ok(def.clone()),
                PropState::Empty | PropState::Failed => {
                    *st = PropState::Defining;
                    drop(st);
                    let mut guard = PropDefineGuard {
                        entry: Arc::clone(&entry),
                        finished: false,
                    };
                    let res = compute();
                    let mut st2 = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    match &res {
                        Ok(def) => {
                            *st2 = PropState::Ready(def.clone());
                        }
                        Err(_) => {
                            *st2 = PropState::Failed;
                        }
                    }
                    guard.finished = true;
                    #[cfg(not(target_arch = "wasm32"))]
                    entry.cv.notify_all();
                    return res;
                }
                PropState::Defining => {
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        let deadline = Instant::now() + timeout;
                        while matches!(*st, PropState::Defining) {
                            let now = Instant::now();
                            if now >= deadline {
                                return Err(format_user_prop_timeout(display_name, pat));
                            }
                            let rem = deadline.saturating_duration_since(now);
                            let (next_st, wait_res) = entry
                                .cv
                                .wait_timeout(st, rem)
                                .unwrap_or_else(|e| e.into_inner());
                            st = next_st;
                            if wait_res.timed_out() && matches!(*st, PropState::Defining) {
                                return Err(format_user_prop_timeout(display_name, pat));
                            }
                        }
                    }
                    #[cfg(target_arch = "wasm32")]
                    {
                        return Err(format_user_prop_timeout(display_name, pat));
                    }
                }
            }
        }
    }
}

// =========================================================================
// GAP-04: User-Defined Unicode Properties Runtime Expansion (`\p{Is*}`/`\p{In*}`)
// =========================================================================

#[cold]
#[inline(never)]
fn normalize_ranges(input: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    let mut split: Vec<(u32, u32)> = Vec::with_capacity(input.len());
    for (lo, hi) in input {
        if lo > hi || lo > 0x10FFFF {
            continue;
        }
        let hi = hi.min(0x10FFFF);
        // Split around UTF-16 surrogates (0xD800..=0xDFFF) so every range is valid Unicode scalar values.
        if hi < 0xD800 || lo > 0xDFFF {
            split.push((lo, hi));
        } else {
            if lo < 0xD800 {
                split.push((lo, 0xD7FF));
            }
            if hi > 0xDFFF {
                split.push((0xE000, hi));
            }
        }
    }
    if split.is_empty() {
        return split;
    }
    split.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(split.len());
    let mut cur = split[0];
    for &(lo, hi) in &split[1..] {
        if lo <= cur.1.saturating_add(1) {
            if hi > cur.1 {
                cur.1 = hi;
            }
        } else {
            out.push(cur);
            cur = (lo, hi);
        }
    }
    out.push(cur);
    out
}

#[cold]
#[inline(never)]
fn ranges_union(a: &[(u32, u32)], b: &[(u32, u32)]) -> Vec<(u32, u32)> {
    if a.is_empty() {
        return b.to_vec();
    }
    if b.is_empty() {
        return a.to_vec();
    }
    let mut all = Vec::with_capacity(a.len() + b.len());
    all.extend_from_slice(a);
    all.extend_from_slice(b);
    normalize_ranges(all)
}

#[cold]
#[inline(never)]
fn ranges_intersect(a: &[(u32, u32)], b: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        let lo = a[i].0.max(b[j].0);
        let hi = a[i].1.min(b[j].1);
        if lo <= hi {
            out.push((lo, hi));
        }
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out
}

#[cold]
#[inline(never)]
fn ranges_diff(a: &[(u32, u32)], b: &[(u32, u32)]) -> Vec<(u32, u32)> {
    if a.is_empty() || b.is_empty() {
        return a.to_vec();
    }
    let mut out = Vec::with_capacity(a.len());
    let mut j = 0usize;
    for &(mut lo, hi) in a {
        while j < b.len() && b[j].1 < lo {
            j += 1;
        }
        let mut k = j;
        while k < b.len() && b[k].0 <= hi {
            let (blo, bhi) = b[k];
            if blo > lo {
                out.push((lo, blo - 1));
            }
            if bhi >= hi {
                lo = hi.saturating_add(1);
                break;
            }
            lo = bhi + 1;
            k += 1;
        }
        if lo <= hi {
            out.push((lo, hi));
        }
    }
    out
}

#[cold]
#[inline(never)]
fn ranges_complement(a: &[(u32, u32)]) -> Vec<(u32, u32)> {
    const ALL_UNICODE: [(u32, u32); 2] = [(0x0000, 0xD7FF), (0xE000, 0x10FFFF)];
    ranges_diff(&ALL_UNICODE, a)
}

#[cold]
#[inline(never)]
fn encode_ranges(ranges: &[(u32, u32)]) -> String {
    let mut out = String::with_capacity(ranges.len() * 12);
    for (idx, &(lo, hi)) in ranges.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        if lo == hi {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{:x}", lo));
        } else {
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{:x}-{:x}", lo, hi));
        }
    }
    out
}

#[cold]
#[inline(never)]
fn decode_ranges(s: &str) -> Vec<(u32, u32)> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for part in s.split(',') {
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (u32::from_str_radix(a, 16), u32::from_str_radix(b, 16)) {
                out.push((lo, hi));
            }
        } else if let Ok(cp) = u32::from_str_radix(part, 16) {
            out.push((cp, cp));
        }
    }
    out
}

#[cold]
#[inline(never)]
fn append_perl_ranges_body(ranges: &[(u32, u32)], out: &mut String) {
    for &(lo, hi) in ranges {
        if lo == hi {
            let _ = std::fmt::Write::write_fmt(out, format_args!("\\x{{{:04X}}}", lo));
        } else {
            let _ = std::fmt::Write::write_fmt(
                out,
                format_args!("\\x{{{:04X}}}-\\x{{{:04X}}}", lo, hi),
            );
        }
    }
}

const SUPER_UNICODE_MARKER: (u32, u32) = (u32::MAX, u32::MAX);
const SUPER_UNICODE_PAT: &str = "(?:\u{10FFFE}\u{10FFFF}\u{10FFFE}(?:1[1-9a-fA-F][0-9a-fA-F]{4}|[2-9a-fA-F][0-9a-fA-F]{5}|[1-9a-fA-F][0-9a-fA-F]{6,14}|[1-7][0-9a-fA-F]{15})\u{10FFFF})";

#[cold]
#[inline(never)]
fn format_ranges_as_perl_class(
    ranges: &[(u32, u32)],
    neg: bool,
    in_char_class: bool,
    folded: bool,
) -> String {
    if !in_char_class && !neg && ranges == [SUPER_UNICODE_MARKER] {
        return SUPER_UNICODE_PAT.to_owned();
    }
    if !in_char_class && ranges.contains(&SUPER_UNICODE_MARKER) {
        let normal: Vec<(u32, u32)> = ranges
            .iter()
            .copied()
            .filter(|&r| r != SUPER_UNICODE_MARKER)
            .collect();
        if normal.is_empty() {
            return if neg {
                "[\\x{0000}-\\x{D7FF}\\x{E000}-\\x{10FFFF}]".to_owned()
            } else {
                SUPER_UNICODE_PAT.to_owned()
            };
        }
        let mut norm_cls = format_ranges_as_perl_class(&normal, neg, false, folded);
        if !neg {
            return format!("(?:{}|{})", norm_cls, SUPER_UNICODE_PAT);
        }
        norm_cls.insert_str(0, "(?!");
        norm_cls.push(')');
        return norm_cls;
    }
    if in_char_class {
        let filtered: Vec<(u32, u32)> = ranges
            .iter()
            .copied()
            .filter(|&r| r != SUPER_UNICODE_MARKER)
            .collect();
        let mut out = String::new();
        if neg {
            let comp = ranges_complement(&filtered);
            append_perl_ranges_body(&comp, &mut out);
        } else {
            append_perl_ranges_body(&filtered, &mut out);
        }
        return out;
    }
    if ranges.is_empty() {
        return if neg {
            "[\\s\\S]".to_owned()
        } else {
            "[^\\s\\S]".to_owned()
        };
    }
    let mut out = String::with_capacity(ranges.len() * 16 + 12);
    if folded {
        out.push_str("(?-i:");
    }
    out.push('[');
    if neg {
        out.push('^');
    }
    append_perl_ranges_body(ranges, &mut out);
    out.push(']');
    if folded {
        out.push(')');
    }
    out
}

#[cold]
#[inline(never)]
fn parse_bracket_escape(chars: &[char], pos: &mut usize) -> Option<u32> {
    if *pos >= chars.len() {
        return None;
    }
    let c = chars[*pos];
    *pos += 1;
    match c {
        'u' | 'x' => {
            if *pos < chars.len() && chars[*pos] == '{' {
                *pos += 1;
                let start = *pos;
                while *pos < chars.len() && chars[*pos] != '}' {
                    *pos += 1;
                }
                if *pos >= chars.len() {
                    return None;
                }
                let hex: String = chars[start..*pos].iter().collect();
                *pos += 1;
                u32::from_str_radix(&hex, 16).ok()
            } else if c == 'x' && *pos + 2 <= chars.len() {
                let hex: String = chars[*pos..*pos + 2].iter().collect();
                *pos += 2;
                u32::from_str_radix(&hex, 16).ok()
            } else if c == 'u' && *pos + 4 <= chars.len() {
                let hex: String = chars[*pos..*pos + 4].iter().collect();
                *pos += 4;
                u32::from_str_radix(&hex, 16).ok()
            } else {
                None
            }
        }
        't' => Some(b'\t' as u32),
        'n' => Some(b'\n' as u32),
        'r' => Some(b'\r' as u32),
        'f' => Some(0x0C),
        'v' => Some(0x0B),
        'a' => Some(0x07),
        '\\' | '-' | ']' | '[' | '^' | '/' | '.' | '+' | '*' | '?' | '(' | ')' | '{' | '}'
        | '|' | '$' | '~' | '&' => Some(c as u32),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn parse_normalized_bracket_class(norm: &str) -> Option<Vec<(u32, u32)>> {
    let mut s = norm;
    if let Some(rest) = s.strip_prefix("(?") {
        let close = rest.find(')')?;
        s = &rest[close + 1..];
    }
    s = s.strip_prefix("\\A")?.strip_suffix("\\z")?;
    if s == "[^\\s\\S]" {
        return Some(Vec::new());
    }
    if s == "[\\s\\S]" {
        return Some(vec![(0x0000, 0xD7FF), (0xE000, 0x10FFFF)]);
    }
    if !s.starts_with('[') || !s.ends_with(']') {
        return None;
    }
    let mut inner = &s[1..s.len() - 1];
    let neg = if let Some(rest) = inner.strip_prefix('^') {
        inner = rest;
        true
    } else {
        false
    };
    let chars: Vec<char> = inner.chars().collect();
    let mut pos = 0usize;
    let mut ranges = Vec::new();
    while pos < chars.len() {
        let c = chars[pos];
        let lo = if c == '\\' {
            pos += 1;
            parse_bracket_escape(&chars, &mut pos)?
        } else if c == '[' || c == ']' {
            return None;
        } else {
            pos += 1;
            c as u32
        };
        if pos + 1 < chars.len() && chars[pos] == '-' {
            pos += 1;
            let hi = if chars[pos] == '\\' {
                pos += 1;
                parse_bracket_escape(&chars, &mut pos)?
            } else {
                let hc = chars[pos];
                pos += 1;
                hc as u32
            };
            ranges.push((lo, hi));
        } else {
            ranges.push((lo, lo));
        }
    }
    let norm_r = normalize_ranges(ranges);
    Some(if neg {
        ranges_complement(&norm_r)
    } else {
        norm_r
    })
}

#[cold]
#[inline(never)]
fn resolve_builtin_uniprop_ranges(
    cache: &Mutex<HashMap<String, Vec<(u32, u32)>>>,
    prop: &str,
) -> Option<Vec<(u32, u32)>> {
    let key = prop.trim();
    if key.is_empty() {
        return None;
    }
    if let Some(hit) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(key) {
        return Some(hit.clone());
    }
    let pat = format!("\\A\\p{{{}}}\\z", key);
    let rx = CompiledRegex::compile(&pat, RegexFlags::default()).ok()?;
    let ranges = if let RegexBackend::Fast(ref re) = rx.backend {
        if let Some(fast) = parse_normalized_bracket_class(re.as_str()) {
            fast
        } else {
            scan_compiled_regex_ranges(&rx)
        }
    } else {
        scan_compiled_regex_ranges(&rx)
    };
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key.to_owned(), ranges.clone());
    Some(ranges)
}

#[cold]
#[inline(never)]
fn scan_compiled_regex_ranges(rx: &CompiledRegex) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut cur_start: Option<u32> = None;
    let mut cur_end: u32 = 0;
    let mut buf = [0u8; 4];
    for cp in 0u32..=0x10FFFF {
        if (0xD800..=0xDFFF).contains(&cp) {
            if let Some(s) = cur_start.take() {
                out.push((s, cur_end));
            }
            continue;
        }
        let Some(ch) = char::from_u32(cp) else {
            continue;
        };
        let s = ch.encode_utf8(&mut buf);
        if rx.find_from(s, 0).is_some() {
            if cur_start.is_none() {
                cur_start = Some(cp);
            }
            cur_end = cp;
        } else if let Some(st) = cur_start.take() {
            out.push((st, cur_end));
        }
    }
    if let Some(st) = cur_start {
        out.push((st, cur_end));
    }
    out
}

#[inline(never)]
fn parse_user_prop_ident(raw: &str) -> Option<(Option<&str>, &str)> {
    let s = raw.trim();
    if s.is_empty() || s.contains('=') || s == "Is_Is_Any" {
        return None;
    }
    let (pkg_opt, last) = match s.rsplit_once("::") {
        Some((p, l)) => (Some(if p.is_empty() { "main" } else { p }), l),
        None => (None, s),
    };
    if let Some(pref) = pkg_opt {
        for seg in pref.split("::") {
            let b = seg.as_bytes();
            if b.is_empty()
                || !(b[0].is_ascii_alphabetic() || b[0] == b'_')
                || !b[1..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                return None;
            }
        }
    }
    if last == "Is_Is_Any" || last.len() <= 2 {
        return None;
    }
    if !(last.starts_with("Is") || last.starts_with("In")) {
        return None;
    }
    if !last.as_bytes().iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') {
        return None;
    }
    Some((pkg_opt, last))
}

#[cold]
#[inline(never)]
fn parse_perl_hex_cp(tok: &str) -> Result<u64, bool> {
    if tok.is_empty() || !tok.as_bytes().iter().all(|b| b.is_ascii_hexdigit()) {
        return Err(false); // not hex
    }
    let trimmed = tok.trim_start_matches('0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    if trimmed.len() > 16 {
        return Err(true); // overflow > i64::MAX
    }
    match u64::from_str_radix(trimmed, 16) {
        Ok(v) if v <= i64::MAX as u64 => Ok(v),
        _ => Err(true),
    }
}

#[cold]
#[inline(never)]
fn resolve_user_prop_ranges(
    vm: &mut Vm,
    pkg_sym: SymId,
    short_name: &str,
    display_name: &str,
    pat: &str,
    folded: bool,
    visited: &mut Vec<String>,
) -> VmResult<Vec<(u32, u32)>> {
    let pkg_str = vm.interner.resolve(pkg_sym).to_owned();
    let fq_name = format!("{}::{}", pkg_str, short_name);

    // Cycle check MUST happen before hitting `user_prop_cache()` so a thread never deadlocks
    // waiting on its own `PropState::Defining` entry.
    if visited.iter().any(|v| v == &fq_name) {
        return Err(format!(
            "Infinite recursion in user-defined property \"{}\"",
            fq_name
        ));
    }

    let short_sym = vm.interner.intern(short_name);
    if vm.find_sub_in_pkg(pkg_sym, short_sym).is_none() {
        return Err(format!(
            "Can't find Unicode property definition \"{}\"",
            display_name
        ));
    }

    visited.push(fq_name.clone());
    let (gid, reg, builtin_cache) = {
        let rt = vm_thread_runtime(vm);
        (
            rt.group_id,
            Arc::clone(&rt.user_prop_registry),
            Arc::clone(&rt.builtin_prop_ranges),
        )
    };
    let exp_label = if display_name.contains("::") || reg.is_deferred(gid, &fq_name) {
        fq_name.as_str()
    } else {
        display_name
    };
    let res = reg.resolve_or_compute(
        gid,
        &fq_name,
        display_name,
        pat,
        folded,
        || {
            let fold_arg = if folded { Value::ONE } else { Value::ZERO };
            let ret_val = match vm.call_named_sub(pkg_sym, short_sym, vec![fold_arg], Context::Scalar) {
                Ok(v) => v,
                Err(e) => {
                    return Err(format!(
                        "{} in expansion of {}\n",
                        e.trim_end_matches('\n'),
                        exp_label
                    ));
                }
            };
            let def_str = ret_val
                .to_perl_string(&vm.heap, &vm.interner)
                .into_owned();
            vm.heap.release(ret_val);

            let mut acc: Vec<(u32, u32)> = Vec::new();
            for line in def_str.split('\n') {
                let raw_line = line.trim_end_matches('\r');
                let body = match raw_line.find('#') {
                    Some(idx) => &raw_line[..idx],
                    None => raw_line,
                }
                .trim();
                if body.is_empty() {
                    continue;
                }
                let first_b = body.as_bytes()[0];
                let (op, rest) = if matches!(first_b, b'+' | b'-' | b'&' | b'!') {
                    (first_b as char, body[1..].trim_start())
                } else {
                    ('+', body)
                };
                if rest.is_empty() {
                    return Err(format!(
                        "Can't find Unicode property definition \"{}\" in expansion of {}\n",
                        body, exp_label
                    ));
                }

                let rhs: Vec<(u32, u32)> = if let Some(builtin) = rest.strip_prefix("utf8::") {
                    match resolve_builtin_uniprop_ranges(&builtin_cache, builtin) {
                        Some(r) => r,
                        None => {
                            return Err(format!(
                                "Can't find Unicode property definition \"{}\" in expansion of {}\n",
                                body, exp_label
                            ));
                        }
                    }
                } else if let Some((nested_pkg_opt, nested_short)) = parse_user_prop_ident(rest) {
                    let nested_pkg_sym = match nested_pkg_opt {
                        Some(p) => vm.interner.intern(p),
                        None => pkg_sym,
                    };
                    match resolve_user_prop_ranges(
                        vm,
                        nested_pkg_sym,
                        nested_short,
                        rest,
                        pat,
                        folded,
                        visited,
                    ) {
                        Ok(r) => r,
                        Err(e) => {
                            return Err(format!(
                                "{} in expansion of {}\n",
                                e.trim_end_matches('\n'),
                                exp_label
                            ));
                        }
                    }
                } else {
                    let toks: Vec<&str> = rest.split_whitespace().collect();
                    match toks.as_slice() {
                        [single] => match parse_perl_hex_cp(single) {
                            Ok(cp) => {
                                if cp <= 0x10FFFF {
                                    normalize_ranges(vec![(cp as u32, cp as u32)])
                                } else {
                                    Vec::new()
                                }
                            }
                            Err(true) => {
                                return Err(format!(
                                    "Code point too large in \"{}\" in expansion of {}\n",
                                    raw_line, exp_label
                                ));
                            }
                            Err(false) => {
                                return Err(format!(
                                    "Can't find Unicode property definition \"{}\" in expansion of {}\n",
                                    body, exp_label
                                ));
                            }
                        },
                        [lo_s, hi_s] => {
                            let lo = match parse_perl_hex_cp(lo_s) {
                                Ok(v) => v,
                                Err(true) => {
                                    return Err(format!(
                                        "Code point too large in \"{}\" in expansion of {}\n",
                                        raw_line, exp_label
                                    ));
                                }
                                Err(false) => {
                                    return Err(format!(
                                        "Can't find Unicode property definition \"{}\" in expansion of {}\n",
                                        body, exp_label
                                    ));
                                }
                            };
                            let hi = match parse_perl_hex_cp(hi_s) {
                                Ok(v) => v,
                                Err(true) => {
                                    return Err(format!(
                                        "Code point too large in \"{}\" in expansion of {}\n",
                                        raw_line, exp_label
                                    ));
                                }
                                Err(false) => {
                                    return Err(format!(
                                        "Can't find Unicode property definition \"{}\" in expansion of {}\n",
                                        body, exp_label
                                    ));
                                }
                            };
                            if lo > hi {
                                return Err(format!(
                                    "Illegal range in \"{}\" in expansion of {}\n",
                                    raw_line, exp_label
                                ));
                            }
                            if lo <= 0x10FFFF {
                                normalize_ranges(vec![(lo as u32, hi.min(0x10FFFF) as u32)])
                            } else {
                                Vec::new()
                            }
                        }
                        _ => {
                            return Err(format!(
                                "Can't find Unicode property definition \"{}\" in expansion of {}\n",
                                body, exp_label
                            ));
                        }
                    }
                };

                acc = match op {
                    '+' => ranges_union(&acc, &rhs),
                    '-' => ranges_diff(&acc, &rhs),
                    '&' => ranges_intersect(&acc, &rhs),
                    '!' => {
                        let comp = if rest == "utf8::Any" {
                            vec![SUPER_UNICODE_MARKER]
                        } else {
                            ranges_complement(&rhs)
                        };
                        ranges_union(&acc, &comp)
                    }
                    _ => acc,
                };
            }

            Ok(encode_ranges(&acc))
        },
    );
    visited.pop();
    res.map(|encoded| decode_ranges(&encoded))
}

#[cold]
#[inline(never)]
fn check_user_prop_taint_cold(
    vm: &mut Vm,
    pkg_sym: SymId,
    short_name: &str,
    prop_name: &str,
    pat: &str,
    is_upper_p: bool,
) -> VmResult<()> {
    let pv_opt = vm.frames.last().and_then(|frame| {
        let fid = frame.func_id as usize;
        let ip = frame.ip.saturating_sub(1);
        let base = frame.base_reg;
        let pat_reg = match vm.subs.get(fid).and_then(|s| s.ops.get(ip)) {
            Some(
                Op::MatchRegexDyn { pat_reg, .. }
                | Op::MakeQrDyn { pat_reg, .. }
                | Op::SubstRegexDyn { pat_reg, .. }
                | Op::SubstRegexDynEval { pat_reg, .. },
            ) => *pat_reg,
            _ => return None,
        };
        vm.regs.get(base + pat_reg as usize).copied()
    });
    let tainted = vm.last_dyn_regex_tainted
        || pv_opt.is_some_and(|pv| vm.is_value_tainted(pv));
    if !tainted {
        return Ok(());
    }
    let is_regex_obj = pv_opt.is_some_and(|pv| {
        pv.as_blessable_or_target(&vm.heap)
            .is_some_and(|id| matches!(vm.heap.get(id), Some(HeapObj::Regex(_))))
    });
    let msg = if is_regex_obj {
        format!(
            "Insecure user-defined property \\{}{{{}::{}}} at {} line {}.\n",
            if is_upper_p { 'P' } else { 'p' },
            vm.interner.resolve(pkg_sym),
            short_name,
            vm.current_file(),
            vm.current_line()
        )
    } else {
        format!(
            "Insecure user-defined property \"{}\" in regex; marked by <-- HERE in m/{} <-- HERE / at {} line {}.\n",
            prop_name,
            pat,
            vm.current_file(),
            vm.current_line()
        )
    };
    if vm.taint_mode > 0 {
        Err(msg)
    } else {
        vm.emit_runtime_warning(msg)
    }
}

#[inline(never)]
pub fn expand_user_props(
    vm: &mut Vm,
    pat: &str,
    folded: bool,
    compiling_pkg: SymId,
) -> VmResult<Option<String>> {
    if !pat.contains("\\p{") && !pat.contains("\\P{") {
        return Ok(None);
    }

    let bytes = pat.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 32);
    let mut changed = false;
    let mut i = 0usize;
    let mut in_char_class = false;
    let mut class_first_pos = 0usize;
    let mut in_quotemeta = false;
    let mut cur_folded = folded;
    let mut fold_stack: Vec<bool> = Vec::new();
    let default_pkg = if compiling_pkg != SymId::EMPTY {
        compiling_pkg
    } else {
        SymId::MAIN
    };
    let frame_pkg = vm
        .frames
        .last()
        .map(|f| f.package)
        .filter(|&p| p != SymId::EMPTY);

    while i < len {
        let b = bytes[i];
        if in_quotemeta {
            if b == b'\\' && i + 1 < len && bytes[i + 1] == b'E' {
                out.push_str("\\E");
                i += 2;
                in_quotemeta = false;
                continue;
            }
            let Some(ch) = pat[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if b == b'\\' && i + 1 < len {
            let next = bytes[i + 1];
            if next == b'Q' {
                out.push_str("\\Q");
                i += 2;
                in_quotemeta = true;
                continue;
            }
            if (next == b'p' || next == b'P') && i + 2 < len && bytes[i + 2] == b'{' {
                if let Some(rel_close) = pat[i + 3..].find('}') {
                    let close_idx = i + 3 + rel_close;
                    let raw_inner = &pat[i + 3..close_idx];
                    let trimmed_inner = raw_inner.trim();
                    let is_upper_p = next == b'P';
                    let (neg, prop_name) = if let Some(rest) = trimmed_inner.strip_prefix('^') {
                        (!is_upper_p, rest.trim())
                    } else {
                        (is_upper_p, trimmed_inner)
                    };
                    if let Some((pkg_opt, short_name)) = parse_user_prop_ident(prop_name) {
                        let short_sym = vm.interner.intern(short_name);
                        let resolved_pkg = match pkg_opt {
                            Some(p) => {
                                let ps = vm.interner.intern(p);
                                vm.find_sub_in_pkg(ps, short_sym).map(|_| ps)
                            }
                            None => frame_pkg
                                .filter(|&fp| vm.find_sub_in_pkg(fp, short_sym).is_some())
                                .or_else(|| {
                                    vm.find_sub_in_pkg(default_pkg, short_sym).map(|_| default_pkg)
                                }),
                        };
                        if let Some(pkg_sym) = resolved_pkg {
                            if vm.taint_mode != 0 {
                                check_user_prop_taint_cold(
                                    vm,
                                    pkg_sym,
                                    short_name,
                                    prop_name,
                                    pat,
                                    is_upper_p,
                                )?;
                            }
                            let mut visited = Vec::new();
                            let ranges = resolve_user_prop_ranges(
                                vm,
                                pkg_sym,
                                short_name,
                                prop_name,
                                pat,
                                cur_folded,
                                &mut visited,
                            )?;
                            out.push_str(&format_ranges_as_perl_class(
                                &ranges,
                                neg,
                                in_char_class,
                                cur_folded,
                            ));
                            changed = true;
                            i = close_idx + 1;
                            continue;
                        } else {
                            let def_pkg = match pkg_opt {
                                Some(p) => vm.interner.intern(p),
                                None => frame_pkg.unwrap_or(default_pkg),
                            };
                            let fq = format!("{}::{}", vm.interner.resolve(def_pkg), short_name);
                            let rt = vm_thread_runtime(vm);
                            let gid = rt.group_id;
                            rt.user_prop_registry.mark_deferred(gid, &fq);
                        }
                    }
                    // Not a defined user property: emit verbatim.
                    out.push_str(&pat[i..=close_idx]);
                    i = close_idx + 1;
                    continue;
                }
            }
            // Any other escape sequence: emit backslash + next char verbatim.
            out.push('\\');
            let Some(ch) = pat[i + 1..].chars().next() else {
                break;
            };
            out.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }

        if in_char_class {
            if b == b'[' && i + 1 < len && matches!(bytes[i + 1], b':' | b'.' | b'=') {
                let delim = bytes[i + 1];
                let mut k = i + 2;
                let mut found_end = None;
                while k + 1 < len {
                    if bytes[k] == delim && bytes[k + 1] == b']' {
                        found_end = Some(k + 2);
                        break;
                    }
                    k += 1;
                }
                if let Some(end_idx) = found_end {
                    out.push_str(&pat[i..end_idx]);
                    i = end_idx;
                    continue;
                }
            }
            if b == b']' && i > class_first_pos {
                in_char_class = false;
            }
            let Some(ch) = pat[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if b == b'[' {
            in_char_class = true;
            class_first_pos = if i + 1 < len && bytes[i + 1] == b'^' {
                i + 2
            } else {
                i + 1
            };
            out.push('[');
            i += 1;
            continue;
        }

        if b == b'(' {
            // Skip regex comments `(?#...)` verbatim.
            if i + 2 < len && bytes[i + 1] == b'?' && bytes[i + 2] == b'#' {
                if let Some(rel_end) = pat[i + 3..].find(')') {
                    let end_idx = i + 3 + rel_end;
                    out.push_str(&pat[i..=end_idx]);
                    i = end_idx + 1;
                    continue;
                }
            }
            // Track inline `(?i)` / `(?-i)` / `(?^)` / `(?i:...)` modifiers.
            if i + 1 < len && bytes[i + 1] == b'?' {
                let mut k = i + 2;
                let mut next_folded = cur_folded;
                let mut in_neg = false;
                let mut valid_flags = true;
                let mut saw_flag_or_caret = false;
                while k < len && bytes[k] != b':' && bytes[k] != b')' {
                    match bytes[k] {
                        b'^' if k == i + 2 => {
                            next_folded = false;
                            saw_flag_or_caret = true;
                        }
                        b'-' => {
                            in_neg = true;
                            saw_flag_or_caret = true;
                        }
                        b'i' => {
                            next_folded = !in_neg;
                            saw_flag_or_caret = true;
                        }
                        b'm' | b's' | b'x' | b'n' | b'a' | b'd' | b'l' | b'u' | b'p' => {
                            saw_flag_or_caret = true;
                        }
                        _ => {
                            valid_flags = false;
                            break;
                        }
                    }
                    k += 1;
                }
                if valid_flags && saw_flag_or_caret && k < len {
                    if bytes[k] == b')' {
                        cur_folded = next_folded;
                        out.push_str(&pat[i..=k]);
                        i = k + 1;
                        continue;
                    } else if bytes[k] == b':' {
                        fold_stack.push(cur_folded);
                        cur_folded = next_folded;
                        out.push_str(&pat[i..=k]);
                        i = k + 1;
                        continue;
                    }
                }
            }
            fold_stack.push(cur_folded);
            out.push('(');
            i += 1;
            continue;
        }

        if b == b')' {
            if let Some(prev) = fold_stack.pop() {
                cur_folded = prev;
            }
            out.push(')');
            i += 1;
            continue;
        }

        let Some(ch) = pat[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }

    if changed {
        Ok(Some(out))
    } else {
        Ok(None)
    }
}

// =========================================================================
// GAP-04: True Cross-Thread `threads::shared` SharedStore + Internal Tie Proxies
// =========================================================================

type SharedId = u64;

#[derive(Clone, Debug)]
enum SharedVal {
    Undef,
    Int { val: i64, tainted: bool },
    Float { val: f64, tainted: bool },
    Str { text: String, utf8: bool, tainted: bool },
    Ref(SharedId),
}

enum SharedSlotData {
    Scalar(SharedVal),
    Array(Vec<SharedVal>),
    Hash(HashMap<String, SharedVal>),
}

struct SharedLockState {
    owner_tid: Option<u64>,
    depth: u32,
}

struct SharedSlot {
    #[allow(dead_code)]
    id: SharedId,
    data: Mutex<SharedSlotData>,
    blessed: Mutex<Option<String>>,
    readonly: std::sync::atomic::AtomicBool,
    hash_restricted: Mutex<Option<HashSet<String>>>,
    hash_readonly_keys: Mutex<HashSet<String>>,
    array_readonly_elems: Mutex<HashSet<usize>>,
    lock_mu: Mutex<SharedLockState>,
    #[cfg(not(target_arch = "wasm32"))]
    lock_cv: Condvar,
    cond_mu: Mutex<u64>,
    #[cfg(not(target_arch = "wasm32"))]
    cond_cv: Condvar,
}

impl SharedSlot {
    #[cold]
    #[inline(never)]
    fn new(id: SharedId, data: SharedSlotData) -> Self {
        Self {
            id,
            data: Mutex::new(data),
            blessed: Mutex::new(None),
            readonly: std::sync::atomic::AtomicBool::new(false),
            hash_restricted: Mutex::new(None),
            hash_readonly_keys: Mutex::new(HashSet::default()),
            array_readonly_elems: Mutex::new(HashSet::default()),
            lock_mu: Mutex::new(SharedLockState {
                owner_tid: None,
                depth: 0,
            }),
            #[cfg(not(target_arch = "wasm32"))]
            lock_cv: Condvar::new(),
            cond_mu: Mutex::new(0),
            #[cfg(not(target_arch = "wasm32"))]
            cond_cv: Condvar::new(),
        }
    }

    #[cold]
    #[inline(never)]
    fn lock_reentrant(&self, owner: u64) -> u32 {
        let mut st = self.lock_mu.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match st.owner_tid {
                None => {
                    st.owner_tid = Some(owner);
                    st.depth = 1;
                    return 1;
                }
                Some(o) if o == owner => {
                    st.depth = st.depth.saturating_add(1);
                    return st.depth;
                }
                Some(_) => {
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        st = self.lock_cv.wait(st).unwrap_or_else(|e| e.into_inner());
                    }
                    #[cfg(target_arch = "wasm32")]
                    {
                        st.owner_tid = Some(owner);
                        st.depth = 1;
                        return 1;
                    }
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn unlock_one(&self, owner: u64) -> u32 {
        let mut st = self.lock_mu.lock().unwrap_or_else(|e| e.into_inner());
        if st.owner_tid != Some(owner) {
            return st.depth;
        }
        if st.depth > 1 {
            st.depth -= 1;
            st.depth
        } else {
            st.owner_tid = None;
            st.depth = 0;
            #[cfg(not(target_arch = "wasm32"))]
            self.lock_cv.notify_one();
            0
        }
    }

    #[cold]
    #[inline(never)]
    fn unlock_all_for_owner(&self, owner: u64) -> u32 {
        let mut st = self.lock_mu.lock().unwrap_or_else(|e| e.into_inner());
        if st.owner_tid != Some(owner) {
            return 0;
        }
        let prev = st.depth;
        st.owner_tid = None;
        st.depth = 0;
        #[cfg(not(target_arch = "wasm32"))]
        self.lock_cv.notify_all();
        prev
    }

    #[cold]
    #[inline(never)]
    fn relock_with_depth(&self, owner: u64, depth: u32) {
        let mut st = self.lock_mu.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match st.owner_tid {
                None => {
                    st.owner_tid = Some(owner);
                    st.depth = depth.max(1);
                    return;
                }
                Some(o) if o == owner => {
                    st.depth = st.depth.saturating_add(depth.max(1));
                    return;
                }
                Some(_) => {
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        st = self.lock_cv.wait(st).unwrap_or_else(|e| e.into_inner());
                    }
                    #[cfg(target_arch = "wasm32")]
                    {
                        st.owner_tid = Some(owner);
                        st.depth = depth.max(1);
                        return;
                    }
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn lock_depth(&self) -> u32 {
        let st = self.lock_mu.lock().unwrap_or_else(|e| e.into_inner());
        st.depth
    }

    #[cold]
    #[inline(never)]
    fn cond_signal(&self) {
        let mut gen = self.cond_mu.lock().unwrap_or_else(|e| e.into_inner());
        *gen = gen.wrapping_add(1);
        #[cfg(not(target_arch = "wasm32"))]
        self.cond_cv.notify_one();
    }

    #[cold]
    #[inline(never)]
    fn cond_broadcast(&self) {
        let mut gen = self.cond_mu.lock().unwrap_or_else(|e| e.into_inner());
        *gen = gen.wrapping_add(1);
        #[cfg(not(target_arch = "wasm32"))]
        self.cond_cv.notify_all();
    }

    /// Snapshot-before-unlock `cond_wait` (mathematically zero lost wakeups).
    #[cold]
    #[inline(never)]
    fn cond_wait(&self, lock_slot: &SharedSlot, owner: u64) -> Result<bool, String> {
        let cond_guard = self.cond_mu.lock().unwrap_or_else(|e| e.into_inner());
        let start_gen = *cond_guard;
        let saved_depth = lock_slot.unlock_all_for_owner(owner);
        if saved_depth == 0 {
            drop(cond_guard);
            return Err("You need a lock before you can cond_wait".to_owned());
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut g = cond_guard;
            while *g == start_gen {
                g = self.cond_cv.wait(g).unwrap_or_else(|e| e.into_inner());
            }
            drop(g);
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = start_gen;
            drop(cond_guard);
        }
        lock_slot.relock_with_depth(owner, saved_depth);
        Ok(true)
    }

    /// Snapshot-before-unlock `cond_timedwait` with absolute UNIX epoch seconds deadline.
    #[cold]
    #[inline(never)]
    fn cond_timedwait(
        &self,
        lock_slot: &SharedSlot,
        owner: u64,
        abs_epoch_secs: f64,
    ) -> Result<bool, String> {
        let cond_guard = self.cond_mu.lock().unwrap_or_else(|e| e.into_inner());
        let start_gen = *cond_guard;
        let saved_depth = lock_slot.unlock_all_for_owner(owner);
        if saved_depth == 0 {
            drop(cond_guard);
            return Err("You need a lock before you can cond_timedwait".to_owned());
        }
        #[cfg(not(target_arch = "wasm32"))]
        let signaled = {
            let mut g = cond_guard;
            let mut woke = false;
            while *g == start_gen {
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs_f64())
                    .unwrap_or(0.0);
                let rem_secs = abs_epoch_secs - now_secs;
                if rem_secs <= 0.0 || !rem_secs.is_finite() {
                    break;
                }
                let dur = Duration::from_secs_f64(rem_secs.min(365.0 * 86400.0));
                let (next_g, res) = self
                    .cond_cv
                    .wait_timeout(g, dur)
                    .unwrap_or_else(|e| e.into_inner());
                g = next_g;
                if *g != start_gen {
                    woke = true;
                    break;
                }
                if res.timed_out() {
                    break;
                }
            }
            if *g != start_gen {
                woke = true;
            }
            drop(g);
            woke
        };
        #[cfg(target_arch = "wasm32")]
        let signaled = {
            let _ = (start_gen, abs_epoch_secs);
            drop(cond_guard);
            true
        };
        lock_slot.relock_with_depth(owner, saved_depth);
        Ok(signaled)
    }
}

struct SharedStore {
    next_id: PortableAtomicU64,
    slots: RwLock<HashMap<SharedId, Arc<SharedSlot>>>,
}

impl SharedStore {
    #[cold]
    #[inline(never)]
    fn new() -> Self {
        Self {
            next_id: PortableAtomicU64::new(1),
            slots: RwLock::new(HashMap::new()),
        }
    }

    #[cold]
    #[inline(never)]
    fn alloc_slot(&self, data: SharedSlotData) -> Arc<SharedSlot> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let slot = Arc::new(SharedSlot::new(id, data));
        self.slots
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, Arc::clone(&slot));
        slot
    }

    #[cold]
    #[inline(never)]
    fn get_slot(&self, id: SharedId) -> Option<Arc<SharedSlot>> {
        self.slots
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()
    }
}

#[cold]
#[inline(never)]
fn vm_shared_store(vm: &mut Vm) -> Arc<SharedStore> {
    Arc::clone(&vm_thread_runtime(vm).shared_store)
}

#[cold]
#[inline(never)]
fn current_lock_owner_uid(vm: &mut Vm) -> u64 {
    vm_thread_runtime(vm).lock_owner_uid
}

#[cold]
#[inline(never)]
fn drain_thread_held_shared_locks(vm: &mut Vm) {
    let (owner, held, store) = {
        let rt = vm_thread_runtime(vm);
        (
            rt.lock_owner_uid,
            std::mem::take(&mut rt.held_shared_locks),
            Arc::clone(&rt.shared_store),
        )
    };
    if held.is_empty() {
        return;
    }
    for sid in held.into_iter().rev() {
        if let Some(slot) = store.get_slot(sid) {
            slot.unlock_all_for_owner(owner);
        }
    }
}

const EXT_KEY_SHARED_PROXY_CAPS: &str = "ts_proxy_caps";
type SharedProxyCapMap = std::collections::HashMap<(GcId, u32), (SharedId, u8, GcId)>;

#[cold]
#[inline(never)]
fn register_shared_proxy_cap(vm: &mut Vm, proxy_id: GcId, sid: SharedId, kind: u8, target_tid: GcId) {
    let pgen = vm.heap.gen_of(proxy_id);
    let need_prune = vm
        .ext_state::<SharedProxyCapMap>(EXT_KEY_SHARED_PROXY_CAPS)
        .map(|m| m.len() > 256)
        .unwrap_or(false);
    if need_prune {
        let dead: Vec<(GcId, u32)> = vm
            .ext_state::<SharedProxyCapMap>(EXT_KEY_SHARED_PROXY_CAPS)
            .map(|m| {
                m.keys()
                    .copied()
                    .filter(|&(pid, g)| !vm.heap.is_alive_gen(pid, g))
                    .collect()
            })
            .unwrap_or_default();
        if !dead.is_empty() {
            let caps = vm.ext_state_mut::<SharedProxyCapMap>(EXT_KEY_SHARED_PROXY_CAPS);
            for k in dead {
                caps.remove(&k);
            }
        }
    }
    vm.ext_state_mut::<SharedProxyCapMap>(EXT_KEY_SHARED_PROXY_CAPS)
        .insert((proxy_id, pgen), (sid, kind, target_tid));
}

#[cold]
#[inline(never)]
fn extract_shared_proxy_cap(vm: &Vm, tie_obj: Value) -> Option<(SharedId, u8, GcId)> {
    let pid = tie_obj.as_blessable_or_target(&vm.heap)?;
    let pgen = vm.heap.gen_of(pid);
    vm.ext_state::<SharedProxyCapMap>(EXT_KEY_SHARED_PROXY_CAPS)?
        .get(&(pid, pgen))
        .copied()
}

#[cold]
#[inline(never)]
fn extract_shared_id_from_tie_obj(vm: &Vm, tie_obj: Value) -> Option<SharedId> {
    extract_shared_proxy_cap(vm, tie_obj).map(|(sid, _, _)| sid)
}

#[cold]
#[inline(never)]
fn extract_shared_scalar_target_from_tie_obj(vm: &Vm, tie_obj: Value) -> Option<(SharedId, GcId)> {
    extract_shared_proxy_cap(vm, tie_obj)
        .and_then(|(sid, kind, tid)| (kind == 0).then_some((sid, tid)))
}

#[cold]
#[inline(never)]
fn sync_shared_scalar_cell(vm: &mut Vm, tid: GcId) {
    if vm.is_readonly(tid) || !matches!(vm.heap.get(tid), Some(HeapObj::ScalarCell(_))) {
        return;
    }
    let Some(sid) = shared_id_of_gc_id(vm, tid) else {
        return;
    };
    let Some(slot) = vm_shared_store(vm).get_slot(sid) else {
        return;
    };
    let sv = {
        let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        match &*d {
            SharedSlotData::Scalar(v) => v.clone(),
            _ => return,
        }
    };
    let local_v = shared_val_to_value(vm, &sv);
    if local_v.as_ref_target(&vm.heap) != Some(tid) {
        vm.heap.cell_set(tid, local_v);
    }
    vm.heap.release(local_v);
}

#[cold]
#[inline(never)]
fn shared_id_of_gc_id(vm: &Vm, tid: GcId) -> Option<SharedId> {
    if let Some(obj) = vm.tied_scalars.get_live(tid, &vm.heap) {
        if let Some(sid) = extract_shared_id_from_tie_obj(vm, obj) {
            return Some(sid);
        }
    }
    if let Some(obj) = vm.tied_arrays.get_live(tid, &vm.heap) {
        if let Some(sid) = extract_shared_id_from_tie_obj(vm, obj) {
            return Some(sid);
        }
    }
    if let Some(obj) = vm.tied_hashes.get_live(tid, &vm.heap) {
        if let Some(sid) = extract_shared_id_from_tie_obj(vm, obj) {
            return Some(sid);
        }
    }
    None
}

#[cold]
#[inline(never)]
fn bind_gc_id_to_shared_slot(vm: &mut Vm, tid: GcId, sid: SharedId) {
    ensure_shared_proxy_packages(vm);
    match vm.heap.get(tid) {
        Some(HeapObj::ScalarCell(_)) => {
            let pkg = vm.interner.intern("threads::shared::_Scalar");
            let proxy_arr = vm.heap.alloc(HeapObj::Array(Vec::new()));
            vm.heap.set_blessed(proxy_arr, Some(pkg));
            register_shared_proxy_cap(vm, proxy_arr, sid, 0, tid);
            let proxy_ref = vm.heap.alloc_ref(proxy_arr);
            vm.heap.release_id(proxy_arr);
            if let Some(old) = vm.tied_scalars.insert_live(tid, proxy_ref, &vm.heap) {
                vm.heap.release(old);
            }
        }
        Some(HeapObj::Array(_)) => {
            let pkg = vm.interner.intern("threads::shared::_Array");
            let proxy_cell = vm.heap.alloc_cell(Value::UNDEF);
            vm.heap.set_blessed(proxy_cell, Some(pkg));
            register_shared_proxy_cap(vm, proxy_cell, sid, 1, tid);
            let proxy_ref = vm.heap.alloc_ref(proxy_cell);
            vm.heap.release_id(proxy_cell);
            if let Some(old) = vm.tied_arrays.insert_live(tid, proxy_ref, &vm.heap) {
                vm.heap.release(old);
            }
        }
        Some(HeapObj::Hash(_)) => {
            let pkg = vm.interner.intern("threads::shared::_Hash");
            let proxy_arr = vm.heap.alloc(HeapObj::Array(vec![
                Value::ZERO,
                Value::ZERO,
                Value::UNDEF,
            ]));
            vm.heap.set_blessed(proxy_arr, Some(pkg));
            register_shared_proxy_cap(vm, proxy_arr, sid, 2, tid);
            let proxy_ref = vm.heap.alloc_ref(proxy_arr);
            vm.heap.release_id(proxy_arr);
            if let Some(old) = vm.tied_hashes.insert_live(tid, proxy_ref, &vm.heap) {
                vm.heap.release(old);
            }
        }
        _ => {}
    }
    mark_shared_id(vm, tid);
}

#[cold]
#[inline(never)]
fn shared_slot_of_gc_id(vm: &Vm, tid: GcId) -> Option<Arc<SharedSlot>> {
    let sid = shared_id_of_gc_id(vm, tid)?;
    vm_thread_runtime_opt(vm)?.shared_store.get_slot(sid)
}

#[cold]
#[inline(never)]
pub(crate) fn shared_sync_readonly(vm: &Vm, tid: GcId, want_ro: bool) {
    if let Some(slot) = shared_slot_of_gc_id(vm, tid) {
        slot.readonly.store(want_ro, Ordering::Release);
    }
}

#[cold]
#[inline(never)]
pub(crate) fn shared_is_readonly(vm: &Vm, tid: GcId) -> bool {
    shared_slot_of_gc_id(vm, tid).is_some_and(|slot| slot.readonly.load(Ordering::Acquire))
}

#[cold]
#[inline(never)]
pub(crate) fn shared_is_hash_locked(vm: &Vm, hid: GcId) -> bool {
    shared_slot_of_gc_id(vm, hid).is_some_and(|slot| {
        slot.readonly.load(Ordering::Acquire)
            || slot
                .hash_restricted
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
    })
}

#[cold]
#[inline(never)]
pub(crate) fn shared_hash_contains_key(vm: &Vm, hid: GcId, key: &str) -> Option<bool> {
    let slot = shared_slot_of_gc_id(vm, hid)?;
    let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
    match &*d {
        SharedSlotData::Hash(m) => Some(m.contains_key(key)),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn shared_get_restricted_keys(vm: &Vm, hid: GcId) -> Option<HashSet<String>> {
    let slot = shared_slot_of_gc_id(vm, hid)?;
    let res = slot
        .hash_restricted
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    res
}

#[cold]
#[inline(never)]
fn shared_set_restricted_keys(vm: &Vm, hid: GcId, allowed: Option<HashSet<String>>) {
    if let Some(slot) = shared_slot_of_gc_id(vm, hid) {
        *slot
            .hash_restricted
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = allowed;
    }
}

#[cold]
#[inline(never)]
fn shared_set_hash_lock_state(
    vm: &Vm,
    hid: GcId,
    allowed: Option<HashSet<String>>,
    ro_keys: HashSet<String>,
) {
    if let Some(slot) = shared_slot_of_gc_id(vm, hid) {
        *slot
            .hash_restricted
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = allowed;
        *slot
            .hash_readonly_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = ro_keys;
    }
}

#[cold]
#[inline(never)]
pub(crate) fn shared_sync_hash_readonly_key(vm: &Vm, hid: GcId, key: &str, want_ro: bool) {
    if let Some(slot) = shared_slot_of_gc_id(vm, hid) {
        let mut ro = slot
            .hash_readonly_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if want_ro {
            ro.insert(key.to_owned());
        } else {
            ro.remove(key);
        }
    }
}

#[cold]
#[inline(never)]
pub(crate) fn shared_is_hash_key_readonly(vm: &Vm, hid: GcId, key: &str) -> bool {
    shared_slot_of_gc_id(vm, hid).is_some_and(|slot| {
        slot.readonly.load(Ordering::Acquire)
            || slot
                .hash_readonly_keys
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(key)
    })
}

#[cold]
#[inline(never)]
pub(crate) fn shared_array_len(vm: &Vm, aid: GcId) -> Option<usize> {
    let slot = shared_slot_of_gc_id(vm, aid)?;
    let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
    match &*d {
        SharedSlotData::Array(v) => Some(v.len()),
        _ => None,
    }
}

#[cold]
#[inline(never)]
pub(crate) fn shared_sync_array_readonly_elem(
    vm: &mut Vm,
    aid: GcId,
    idx: usize,
    want_ro: bool,
) -> VmResult<()> {
    let Some(slot) = shared_slot_of_gc_id(vm, aid) else {
        return Ok(());
    };
    if want_ro {
        {
            let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
            if let SharedSlotData::Array(ref mut v) = *d {
                if idx >= v.len() {
                    if slot.readonly.load(Ordering::Acquire) {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    let new_len = idx
                        .checked_add(1)
                        .ok_or_else(|| "Out of memory during shared array extend\n".to_owned())?;
                    vm.check_arr_budget(new_len)?;
                    let add = new_len - v.len();
                    v.try_reserve(add)
                        .map_err(|_| "Out of memory during shared array extend\n".to_owned())?;
                    v.resize(new_len, SharedVal::Undef);
                }
            }
        }
        slot.array_readonly_elems
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(idx);
    } else {
        slot.array_readonly_elems
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&idx);
    }
    Ok(())
}

#[cold]
#[inline(never)]
pub(crate) fn shared_is_array_elem_readonly(vm: &Vm, aid: GcId, idx: usize) -> bool {
    shared_slot_of_gc_id(vm, aid).is_some_and(|slot| {
        slot.readonly.load(Ordering::Acquire)
            || slot
                .array_readonly_elems
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&idx)
    })
}

#[cold]
#[inline(never)]
fn shared_slot_check_hash_read(vm: &Vm, slot: &SharedSlot, key: &str) -> VmResult<()> {
    if slot.readonly.load(Ordering::Acquire) {
        let exists = {
            let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
            matches!(&*d, SharedSlotData::Hash(m) if m.contains_key(key))
        };
        if !exists {
            return Err(vm.err_at(&format!(
                "Attempt to access disallowed key '{}' in a restricted hash",
                key
            )));
        }
    }
    if let Some(ref allowed) = *slot
        .hash_restricted
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    {
        if !allowed.contains(key) {
            return Err(vm.err_at(&format!(
                "Attempt to access disallowed key '{}' in a restricted hash",
                key
            )));
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn shared_slot_check_hash_write(vm: &Vm, slot: &SharedSlot, key: &str) -> VmResult<()> {
    if slot.readonly.load(Ordering::Acquire) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    if let Some(ref allowed) = *slot
        .hash_restricted
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    {
        if !allowed.contains(key) {
            return Err(vm.err_at(&format!(
                "Attempt to access disallowed key '{}' in a restricted hash",
                key
            )));
        }
    }
    if slot
        .hash_readonly_keys
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(key)
    {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn shared_slot_check_hash_delete(vm: &Vm, slot: &SharedSlot, key: &str) -> VmResult<()> {
    if slot.readonly.load(Ordering::Acquire) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    if let Some(ref allowed) = *slot
        .hash_restricted
        .lock()
        .unwrap_or_else(|e| e.into_inner())
    {
        if slot
            .hash_readonly_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(key)
        {
            return Err(vm.err_at(&format!(
                "Attempt to delete readonly key '{}' from a restricted hash",
                key
            )));
        }
        if !allowed.contains(key) {
            return Err(vm.err_at(&format!(
                "Attempt to delete disallowed key '{}' from a restricted hash",
                key
            )));
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn shared_slot_check_hash_clear(vm: &Vm, slot: &SharedSlot) -> VmResult<()> {
    if slot.readonly.load(Ordering::Acquire) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let is_restricted = slot
        .hash_restricted
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some();
    if is_restricted {
        let ro_keys = slot
            .hash_readonly_keys
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !ro_keys.is_empty() {
            let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
            if let SharedSlotData::Hash(ref m) = *d {
                for k in m.keys() {
                    if ro_keys.contains(k) {
                        return Err(vm.err_at(&format!(
                            "Attempt to delete readonly key '{}' from a restricted hash",
                            k
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
pub(crate) fn shared_check_hash_read_allowed(vm: &Vm, hid: GcId, key: &str) -> VmResult<()> {
    if let Some(slot) = shared_slot_of_gc_id(vm, hid) {
        shared_slot_check_hash_read(vm, &slot, key)?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
pub(crate) fn shared_check_hash_write_allowed(vm: &Vm, hid: GcId, key: &str) -> VmResult<()> {
    if let Some(slot) = shared_slot_of_gc_id(vm, hid) {
        shared_slot_check_hash_write(vm, &slot, key)?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
pub(crate) fn shared_check_hash_delete_allowed(vm: &Vm, hid: GcId, key: &str) -> VmResult<()> {
    if let Some(slot) = shared_slot_of_gc_id(vm, hid) {
        shared_slot_check_hash_delete(vm, &slot, key)?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
pub(crate) fn shared_check_hash_clear_allowed(vm: &Vm, hid: GcId) -> VmResult<()> {
    if let Some(slot) = shared_slot_of_gc_id(vm, hid) {
        shared_slot_check_hash_clear(vm, &slot)?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn share_gc_id(vm: &mut Vm, tid: GcId, clear_existing: bool) -> VmResult<Option<SharedId>> {
    let gen = vm.heap.gen_of(tid);
    let has_ro_hash_key = !vm.readonly_hash_keys.is_empty()
        && vm
            .readonly_hash_keys
            .iter()
            .any(|&(h, g, _)| h == tid && g == gen);
    let has_ro_arr_elem = !vm.readonly_array_elems.is_empty()
        && vm
            .readonly_array_elems
            .iter()
            .any(|&(a, g, _)| a == tid && g == gen);
    let has_ro_inner_cell = match vm.heap.get(tid) {
        Some(HeapObj::Array(elems)) => elems.iter().any(|ev| {
            ev.as_heap().is_some_and(|eid| {
                matches!(vm.heap.get(eid), Some(HeapObj::ScalarCell(_)))
                    && (vm.is_readonly(eid) || shared_is_readonly(vm, eid))
            })
        }),
        Some(HeapObj::Hash(m)) => m.values_vec().into_iter().any(|ev| {
            ev.as_heap().is_some_and(|eid| {
                matches!(vm.heap.get(eid), Some(HeapObj::ScalarCell(_)))
                    && (vm.is_readonly(eid) || shared_is_readonly(vm, eid))
            })
        }),
        _ => false,
    };
    if vm.is_readonly(tid)
        || vm.is_hash_restricted(tid)
        || vm.is_named_capture_hash(tid)
        || vm.is_readonly_match_array(tid)
        || shared_is_readonly(vm, tid)
        || shared_is_hash_locked(vm, tid)
        || has_ro_hash_key
        || has_ro_arr_elem
        || has_ro_inner_cell
    {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    if matches!(vm.heap.get(tid), Some(HeapObj::Hash(_))) {
        vm.check_hash_clear_allowed(tid)?;
    }
    if let Some(existing) = shared_id_of_gc_id(vm, tid) {
        return Ok(Some(existing));
    }
    let data = match vm.heap.get(tid) {
        Some(HeapObj::ScalarCell(inner)) => {
            let init = if clear_existing {
                SharedVal::Undef
            } else {
                value_to_shared_val(vm, *inner).unwrap_or(SharedVal::Undef)
            };
            SharedSlotData::Scalar(init)
        }
        Some(HeapObj::Array(elems)) => {
            let init = if clear_existing {
                Vec::new()
            } else {
                elems
                    .iter()
                    .map(|&e| value_to_shared_val(vm, e).unwrap_or(SharedVal::Undef))
                    .collect()
            };
            SharedSlotData::Array(init)
        }
        Some(HeapObj::Hash(m)) => {
            let mut init = HashMap::new();
            if !clear_existing {
                for (k, v) in m.entries_vec() {
                    let sv = value_to_shared_val(vm, v).unwrap_or(SharedVal::Undef);
                    init.insert(k, sv);
                }
            }
            SharedSlotData::Hash(init)
        }
        _ => return Ok(None),
    };
    let slot = vm_shared_store(vm).alloc_slot(data);
    if let Some(bpkg) = vm.heap.blessed(tid) {
        let bname = vm.interner.resolve(bpkg).to_owned();
        *slot.blessed.lock().unwrap_or_else(|e| e.into_inner()) = Some(bname);
    }
    if clear_existing {
        match vm.heap.get_mut(tid) {
            Some(HeapObj::ScalarCell(_)) => {
                vm.heap.cell_set(tid, Value::UNDEF);
            }
            Some(HeapObj::Array(arr)) => {
                let old = std::mem::take(arr);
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
            Some(HeapObj::Hash(h)) => {
                let old = std::mem::replace(h.as_mut(), PerlHash::new());
                for v in old.into_values_vec() {
                    vm.heap.release(v);
                }
            }
            _ => {}
        }
    }
    bind_gc_id_to_shared_slot(vm, tid, slot.id);
    Ok(Some(slot.id))
}

#[cold]
#[inline(never)]
fn value_to_shared_val(vm: &Vm, v: Value) -> VmResult<SharedVal> {
    if v.is_undef() {
        return Ok(SharedVal::Undef);
    }
    if let Some(tid) = v.as_ref_target(&vm.heap) {
        if let Some(sid) = shared_id_of_gc_id(vm, tid) {
            return Ok(SharedVal::Ref(sid));
        }
        return Err(vm.err_at_cur("Invalid value for shared scalar"));
    }
    let tainted = vm.taint_mode != 0 && vm.is_tainted(v);
    if let Some(i) = v.as_inline_int() {
        return Ok(SharedVal::Int { val: i, tainted });
    }
    if let Some(f) = v.as_float() {
        return Ok(SharedVal::Float { val: f, tainted });
    }
    if let Some(id) = v.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::BigInt(n)) => {
                let n = n.get();
                if let Ok(i) = i64::try_from(n) {
                    return Ok(SharedVal::Int { val: i, tainted });
                }
                return Ok(SharedVal::Str {
                    text: n.to_string(),
                    utf8: false,
                    tainted,
                });
            }
            Some(HeapObj::Str(s)) => {
                return Ok(SharedVal::Str {
                    text: s.clone(),
                    utf8: is_utf8_flagged(vm, v),
                    tainted,
                });
            }
            Some(HeapObj::Ref(_) | HeapObj::WeakRef(_, _) | HeapObj::Closure { .. } | HeapObj::Glob(_) | HeapObj::Regex(_) | HeapObj::Io(_)) => {
                return Err(vm.err_at_cur("Invalid value for shared scalar"));
            }
            _ => {}
        }
    }
    let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
    Ok(SharedVal::Str {
        text: s,
        utf8: is_utf8_flagged(vm, v),
        tainted,
    })
}

#[cold]
#[inline(never)]
fn shared_val_to_value(vm: &mut Vm, sv: &SharedVal) -> Value {
    match sv {
        SharedVal::Undef => Value::UNDEF,
        SharedVal::Int { val, tainted } => {
            let v = Value::from_i64(*val, &mut vm.heap);
            if *tainted && vm.taint_mode != 0 {
                let tv = vm.taint_value(v);
                if v.is_heap() {
                    vm.heap.release(v);
                }
                tv
            } else {
                v
            }
        }
        SharedVal::Float { val, tainted } => {
            let v = Value::from_f64(*val);
            if *tainted && vm.taint_mode != 0 {
                let tv = vm.taint_value(v);
                if v.is_heap() {
                    vm.heap.release(v);
                }
                tv
            } else {
                v
            }
        }
        SharedVal::Str { text, utf8, tainted } => {
            let v = vm.heap.alloc_str(text.clone());
            if *utf8 {
                mark_utf8_str_val(vm, v);
            }
            if *tainted && vm.taint_mode != 0 {
                let tv = vm.taint_value(v);
                if v.is_heap() {
                    vm.heap.release(v);
                }
                tv
            } else {
                v
            }
        }
        SharedVal::Ref(sid) => {
            let Some(slot) = vm_shared_store(vm).get_slot(*sid) else {
                return Value::UNDEF;
            };
            let tid = {
                let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
                match &*d {
                    SharedSlotData::Scalar(_) => vm.heap.alloc_cell(Value::UNDEF),
                    SharedSlotData::Array(_) => vm.heap.alloc(HeapObj::Array(Vec::new())),
                    SharedSlotData::Hash(_) => vm.heap.alloc_hash_box(),
                }
            };
            if let Some(ref bpkg) = *slot.blessed.lock().unwrap_or_else(|e| e.into_inner()) {
                let bsym = vm.interner.intern(bpkg);
                vm.heap.set_blessed(tid, Some(bsym));
            }
            if slot.readonly.load(Ordering::Acquire) {
                vm.set_readonly(tid, true);
            }
            bind_gc_id_to_shared_slot(vm, tid, *sid);
            let r = vm.heap.alloc_ref(tid);
            vm.heap.release_id(tid);
            r
        }
    }
}

#[cold]
#[inline(never)]
fn ensure_shared_proxy_packages(vm: &mut Vm) {
    let sc_pkg = vm.interner.intern("threads::shared::_Scalar");
    let fetch_sym = vm.interner.intern("FETCH");
    if vm.find_sub_in_pkg(sc_pkg, fetch_sym).is_some() {
        return;
    }
    register_native(vm, sc_pkg, "FETCH", ts_proxy_scalar_fetch, false);
    register_native(vm, sc_pkg, "STORE", ts_proxy_scalar_store, false);

    let arr_pkg = vm.interner.intern("threads::shared::_Array");
    register_native(vm, arr_pkg, "FETCH", ts_proxy_array_fetch, false);
    register_native(vm, arr_pkg, "STORE", ts_proxy_array_store, false);
    register_native(vm, arr_pkg, "FETCHSIZE", ts_proxy_array_fetchsize, false);
    register_native(vm, arr_pkg, "STORESIZE", ts_proxy_array_storesize, false);
    register_native(vm, arr_pkg, "EXTEND", ts_proxy_array_extend, false);
    register_native(vm, arr_pkg, "EXISTS", ts_proxy_array_exists, false);
    register_native(vm, arr_pkg, "DELETE", ts_proxy_array_delete, false);
    register_native(vm, arr_pkg, "CLEAR", ts_proxy_array_clear, false);
    register_native(vm, arr_pkg, "PUSH", ts_proxy_array_push, false);
    register_native(vm, arr_pkg, "POP", ts_proxy_array_pop, false);
    register_native(vm, arr_pkg, "SHIFT", ts_proxy_array_shift, false);
    register_native(vm, arr_pkg, "UNSHIFT", ts_proxy_array_unshift, false);
    register_native(vm, arr_pkg, "SPLICE", ts_proxy_array_splice, false);

    let hash_pkg = vm.interner.intern("threads::shared::_Hash");
    register_native(vm, hash_pkg, "FETCH", ts_proxy_hash_fetch, false);
    register_native(vm, hash_pkg, "STORE", ts_proxy_hash_store, false);
    register_native(vm, hash_pkg, "EXISTS", ts_proxy_hash_exists, false);
    register_native(vm, hash_pkg, "DELETE", ts_proxy_hash_delete, false);
    register_native(vm, hash_pkg, "CLEAR", ts_proxy_hash_clear, false);
    register_native(vm, hash_pkg, "FIRSTKEY", ts_proxy_hash_firstkey, false);
    register_native(vm, hash_pkg, "NEXTKEY", ts_proxy_hash_nextkey, false);
    register_native(vm, hash_pkg, "SCALAR", ts_proxy_hash_scalar, false);
}

#[cold]
#[inline(never)]
fn proxy_slot(vm: &Vm, args: &[Value]) -> Option<Arc<SharedSlot>> {
    let self_val = *args.first()?;
    let sid = extract_shared_id_from_tie_obj(vm, self_val)?;
    vm_thread_runtime_opt(vm)?.shared_store.get_slot(sid)
}

#[cold]
#[inline(never)]
fn ts_proxy_scalar_fetch(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::UNDEF);
    };
    let sv = {
        let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        match &*d {
            SharedSlotData::Scalar(v) => v.clone(),
            _ => SharedVal::Undef,
        }
    };
    let out = shared_val_to_value(vm, &sv);
    if let Some(&self_val) = args.first() {
        if let Some((sid, tid)) = extract_shared_scalar_target_from_tie_obj(vm, self_val) {
            if shared_id_of_gc_id(vm, tid) == Some(sid)
                && !vm.is_readonly(tid)
                && matches!(vm.heap.get(tid), Some(HeapObj::ScalarCell(_)))
                && out.as_ref_target(&vm.heap) != Some(tid)
            {
                vm.heap.cell_set(tid, out);
            }
        }
    }
    Ok(out)
}

#[cold]
#[inline(never)]
fn ts_proxy_scalar_store(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some((sid, tid)) = extract_shared_scalar_target_from_tie_obj(vm, self_val) else {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    };
    if shared_id_of_gc_id(vm, tid) == Some(sid) && vm.is_readonly(tid) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let Some(slot) = vm_thread_runtime_opt(vm).and_then(|rt| rt.shared_store.get_slot(sid)) else {
        return Ok(Value::UNDEF);
    };
    if slot.readonly.load(Ordering::Acquire) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let val = args.get(1).copied().unwrap_or(Value::UNDEF);
    let sv = value_to_shared_val(vm, val)?;
    {
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        if let SharedSlotData::Scalar(ref mut cur) = *d {
            *cur = sv;
        }
    }
    if shared_id_of_gc_id(vm, tid) == Some(sid)
        && !vm.is_readonly(tid)
        && matches!(vm.heap.get(tid), Some(HeapObj::ScalarCell(_)))
        && val.as_ref_target(&vm.heap) != Some(tid)
    {
        vm.heap.cell_set(tid, val);
    }
    vm.heap.retain(val);
    Ok(val)
}

#[cold]
#[inline(never)]
fn ts_proxy_array_fetch(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::UNDEF);
    };
    let idx = args.get(1).copied().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    let sv = {
        let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        match &*d {
            SharedSlotData::Array(v) => {
                let resolved = if idx < 0 { v.len() as i64 + idx } else { idx };
                if resolved >= 0 && (resolved as usize) < v.len() {
                    v[resolved as usize].clone()
                } else {
                    SharedVal::Undef
                }
            }
            _ => SharedVal::Undef,
        }
    };
    Ok(shared_val_to_value(vm, &sv))
}

#[cold]
#[inline(never)]
fn ts_proxy_array_store(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::UNDEF);
    };
    if slot.readonly.load(Ordering::Acquire) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let idx = args.get(1).copied().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    let val = args.get(2).copied().unwrap_or(Value::UNDEF);
    let sv = value_to_shared_val(vm, val)?;
    {
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        if let SharedSlotData::Array(ref mut v) = *d {
            let resolved = if idx < 0 { v.len() as i64 + idx } else { idx };
            if resolved < 0 {
                return Err(vm.err_at_cur("Modification of non-creatable array value attempted"));
            }
            let u = resolved as usize;
            if slot
                .array_readonly_elems
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&u)
            {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            if u >= v.len() {
                let new_len = u
                    .checked_add(1)
                    .ok_or_else(|| "Out of memory during shared array extend\n".to_owned())?;
                vm.check_arr_budget(new_len)?;
                let add = new_len - v.len();
                v.try_reserve(add)
                    .map_err(|_| "Out of memory during shared array extend\n".to_owned())?;
                v.resize(new_len, SharedVal::Undef);
            }
            v[u] = sv;
        }
    }
    vm.heap.retain(val);
    Ok(val)
}

#[cold]
#[inline(never)]
fn ts_proxy_array_fetchsize(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::ZERO);
    };
    let len = {
        let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        match &*d {
            SharedSlotData::Array(v) => v.len() as i64,
            _ => 0,
        }
    };
    Ok(Value::from_i48_unchecked(len))
}

#[cold]
#[inline(never)]
fn ts_proxy_array_storesize(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::ZERO);
    };
    if slot.readonly.load(Ordering::Acquire) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let sz = args.get(1).copied().map(|v| v.to_i64(&vm.heap)).unwrap_or(0).max(0) as usize;
    {
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        if let SharedSlotData::Array(ref mut v) = *d {
            if sz > v.len() {
                vm.check_arr_budget(sz)?;
                let add = sz - v.len();
                v.try_reserve(add)
                    .map_err(|_| "Out of memory during shared array resize\n".to_owned())?;
            }
            v.resize(sz, SharedVal::Undef);
            slot.array_readonly_elems
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|&i| i < sz);
        }
    }
    Ok(Value::from_i48_unchecked(sz as i64))
}

#[cold]
#[inline(never)]
fn ts_proxy_array_extend(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn ts_proxy_array_exists(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::FALSE);
    };
    let idx = args.get(1).copied().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    let ok = {
        let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        match &*d {
            SharedSlotData::Array(v) => {
                let resolved = if idx < 0 { v.len() as i64 + idx } else { idx };
                resolved >= 0 && (resolved as usize) < v.len()
            }
            _ => false,
        }
    };
    Ok(if ok { Value::ONE } else { Value::FALSE })
}

#[cold]
#[inline(never)]
fn ts_proxy_array_delete(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::UNDEF);
    };
    if slot.readonly.load(Ordering::Acquire) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let idx = args.get(1).copied().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    let old = {
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        match &mut *d {
            SharedSlotData::Array(v) => {
                let resolved = if idx < 0 { v.len() as i64 + idx } else { idx };
                if resolved >= 0 && (resolved as usize) < v.len() {
                    let u = resolved as usize;
                    let prev = std::mem::replace(&mut v[u], SharedVal::Undef);
                    slot.array_readonly_elems
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&u);
                    if u + 1 == v.len() {
                        v.pop();
                    }
                    prev
                } else {
                    SharedVal::Undef
                }
            }
            _ => SharedVal::Undef,
        }
    };
    Ok(shared_val_to_value(vm, &old))
}

#[cold]
#[inline(never)]
fn ts_proxy_array_clear(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if let Some(slot) = proxy_slot(vm, &args) {
        if slot.readonly.load(Ordering::Acquire) {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        if let SharedSlotData::Array(ref mut v) = *d {
            v.clear();
            slot.array_readonly_elems
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn ts_proxy_array_push(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::ZERO);
    };
    if slot.readonly.load(Ordering::Acquire) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let mut vals = Vec::with_capacity(args.len().saturating_sub(1));
    for &a in args.iter().skip(1) {
        vals.push(value_to_shared_val(vm, a)?);
    }
    let len = {
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        if let SharedSlotData::Array(ref mut v) = *d {
            v.extend(vals);
            v.len() as i64
        } else {
            0
        }
    };
    Ok(Value::from_i48_unchecked(len))
}

#[cold]
#[inline(never)]
fn ts_proxy_array_pop(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::UNDEF);
    };
    if slot.readonly.load(Ordering::Acquire) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let popped = {
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        if let SharedSlotData::Array(ref mut v) = *d {
            let p = v.pop();
            if p.is_some() {
                let new_len = v.len();
                slot.array_readonly_elems
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&new_len);
            }
            p.unwrap_or(SharedVal::Undef)
        } else {
            SharedVal::Undef
        }
    };
    Ok(shared_val_to_value(vm, &popped))
}

#[cold]
#[inline(never)]
fn ts_proxy_array_shift(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::UNDEF);
    };
    if slot.readonly.load(Ordering::Acquire) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let shifted = {
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        if let SharedSlotData::Array(ref mut v) = *d {
            if v.is_empty() {
                SharedVal::Undef
            } else {
                let mut ro = slot
                    .array_readonly_elems
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !ro.is_empty() {
                    let shifted_ro: HashSet<usize> =
                        ro.iter().filter_map(|&i| i.checked_sub(1)).collect();
                    *ro = shifted_ro;
                }
                v.remove(0)
            }
        } else {
            SharedVal::Undef
        }
    };
    Ok(shared_val_to_value(vm, &shifted))
}

#[cold]
#[inline(never)]
fn ts_proxy_array_unshift(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::ZERO);
    };
    if slot.readonly.load(Ordering::Acquire) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let mut vals = Vec::with_capacity(args.len().saturating_sub(1));
    for &a in args.iter().skip(1) {
        vals.push(value_to_shared_val(vm, a)?);
    }
    let len = {
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        if let SharedSlotData::Array(ref mut v) = *d {
            let delta = vals.len();
            v.splice(0..0, vals);
            if delta > 0 {
                let mut ro = slot
                    .array_readonly_elems
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !ro.is_empty() {
                    let shifted_ro: HashSet<usize> =
                        ro.iter().map(|&i| i.saturating_add(delta)).collect();
                    *ro = shifted_ro;
                }
            }
            v.len() as i64
        } else {
            0
        }
    };
    Ok(Value::from_i48_unchecked(len))
}

#[cold]
#[inline(never)]
fn ts_proxy_array_splice(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::UNDEF);
    };
    if slot.readonly.load(Ordering::Acquire) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let mut repl = Vec::new();
    for &a in args.iter().skip(3) {
        repl.push(value_to_shared_val(vm, a)?);
    }
    let removed: Vec<SharedVal> = {
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        if let SharedSlotData::Array(ref mut v) = *d {
            let len = v.len() as i64;
            let off_raw = args.get(1).copied().map(|x| x.to_i64(&vm.heap)).unwrap_or(0);
            let start = if off_raw < 0 {
                (len + off_raw).max(0) as usize
            } else {
                (off_raw as usize).min(v.len())
            };
            let end = if let Some(&lv) = args.get(2) {
                if lv.is_defined(&vm.heap) {
                    let l = lv.to_i64(&vm.heap);
                    if l < 0 {
                        (len + l).max(start as i64) as usize
                    } else {
                        start.saturating_add(l as usize).min(v.len())
                    }
                } else {
                    v.len()
                }
            } else {
                v.len()
            };
            let repl_len = repl.len();
            let removed_len = end.saturating_sub(start);
            let out: Vec<SharedVal> = v.splice(start..end, repl).collect();
            {
                let mut ro = slot
                    .array_readonly_elems
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !ro.is_empty() {
                    let mut next_ro = HashSet::with_capacity(ro.len());
                    for &i in ro.iter() {
                        if i < start {
                            next_ro.insert(i);
                        } else if i >= end {
                            next_ro.insert(i - removed_len + repl_len);
                        }
                    }
                    *ro = next_ro;
                }
            }
            out
        } else {
            Vec::new()
        }
    };
    if ctx == Context::List {
        vm.list_buf.clear();
        for sv in &removed {
            let v = shared_val_to_value(vm, sv);
            vm.list_buf.push(v);
        }
        vm.list_written = true;
        return Ok(Value::from_i48_unchecked(removed.len() as i64));
    }
    Ok(removed
        .last()
        .map(|sv| shared_val_to_value(vm, sv))
        .unwrap_or(Value::UNDEF))
}

#[cold]
#[inline(never)]
fn ts_proxy_hash_fetch(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::UNDEF);
    };
    let key = args
        .get(1)
        .copied()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    shared_slot_check_hash_read(vm, &slot, &key)?;
    let sv = {
        let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        match &*d {
            SharedSlotData::Hash(m) => m.get(&key).cloned().unwrap_or(SharedVal::Undef),
            _ => SharedVal::Undef,
        }
    };
    Ok(shared_val_to_value(vm, &sv))
}

#[cold]
#[inline(never)]
fn ts_proxy_hash_store(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::UNDEF);
    };
    let key = args
        .get(1)
        .copied()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    shared_slot_check_hash_write(vm, &slot, &key)?;
    let val = args.get(2).copied().unwrap_or(Value::UNDEF);
    let sv = value_to_shared_val(vm, val)?;
    {
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        if let SharedSlotData::Hash(ref mut m) = *d {
            m.insert(key, sv);
        }
    }
    vm.heap.retain(val);
    Ok(val)
}

#[cold]
#[inline(never)]
fn ts_proxy_hash_exists(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::FALSE);
    };
    let key = args
        .get(1)
        .copied()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let ok = {
        let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        match &*d {
            SharedSlotData::Hash(m) => m.contains_key(&key),
            _ => false,
        }
    };
    Ok(if ok { Value::ONE } else { Value::FALSE })
}

#[cold]
#[inline(never)]
fn ts_proxy_hash_delete(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::UNDEF);
    };
    let key = args
        .get(1)
        .copied()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    shared_slot_check_hash_delete(vm, &slot, &key)?;
    let old = {
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        match &mut *d {
            SharedSlotData::Hash(m) => m.remove(&key).unwrap_or(SharedVal::Undef),
            _ => SharedVal::Undef,
        }
    };
    Ok(shared_val_to_value(vm, &old))
}

#[cold]
#[inline(never)]
fn ts_proxy_hash_clear(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if let Some(slot) = proxy_slot(vm, &args) {
        shared_slot_check_hash_clear(vm, &slot)?;
        let mut d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        if let SharedSlotData::Hash(ref mut m) = *d {
            m.clear();
        }
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn ts_proxy_hash_firstkey(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(proxy_id) = self_val.as_ref_target(&vm.heap) else {
        return Ok(Value::UNDEF);
    };
    if vm.is_readonly(proxy_id)
        || vm.is_readonly_match_array(proxy_id)
        || vm.is_readonly_array_elem(proxy_id, 1)
        || vm.is_readonly_array_elem(proxy_id, 2)
    {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let is_hash_proxy = extract_shared_proxy_cap(vm, self_val)
        .map(|(_, kind, _)| kind == 2)
        .unwrap_or(false);
    if !is_hash_proxy {
        return Ok(Value::UNDEF);
    }
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::UNDEF);
    };
    let keys: Vec<String> = {
        let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        match &*d {
            SharedSlotData::Hash(m) => m.keys().cloned().collect(),
            _ => Vec::new(),
        }
    };
    let first = keys.first().cloned();
    let key_vals: Vec<Value> = keys.into_iter().map(|k| vm.heap.alloc_str(k)).collect();
    let arr_id = vm.heap.alloc(HeapObj::Array(key_vals));
    let arr_ref = vm.heap.alloc_ref(arr_id);
    vm.heap.release_id(arr_id);
    if let Some(HeapObj::Array(elems)) = vm.heap.get_mut(proxy_id) {
        if elems.len() >= 3 {
            let old_idx = elems[1];
            let old_ref = elems[2];
            elems[1] = Value::ONE;
            elems[2] = arr_ref;
            vm.heap.release(old_idx);
            vm.heap.release(old_ref);
        } else {
            vm.heap.release(arr_ref);
        }
    } else {
        vm.heap.release(arr_ref);
    }
    Ok(first.map(|k| vm.heap.alloc_str(k)).unwrap_or(Value::UNDEF))
}

#[cold]
#[inline(never)]
fn ts_proxy_hash_nextkey(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_val) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(proxy_id) = self_val.as_ref_target(&vm.heap) else {
        return Ok(Value::UNDEF);
    };
    if vm.is_readonly(proxy_id)
        || vm.is_readonly_match_array(proxy_id)
        || vm.is_readonly_array_elem(proxy_id, 1)
    {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let is_hash_proxy = extract_shared_proxy_cap(vm, self_val)
        .map(|(_, kind, _)| kind == 2)
        .unwrap_or(false);
    if !is_hash_proxy {
        return Ok(Value::UNDEF);
    }
    let (idx, keys_ref) = match vm.heap.get(proxy_id) {
        Some(HeapObj::Array(elems)) if elems.len() >= 3 => {
            (elems[1].to_i64(&vm.heap).max(0) as usize, elems[2])
        }
        _ => return Ok(Value::UNDEF),
    };
    let Some(arr_id) = keys_ref.as_ref_target(&vm.heap) else {
        return Ok(Value::UNDEF);
    };
    let next_val = match vm.heap.get(arr_id) {
        Some(HeapObj::Array(keys)) => keys.get(idx).copied(),
        _ => None,
    };
    if let Some(v) = next_val {
        if let Some(HeapObj::Array(elems)) = vm.heap.get_mut(proxy_id) {
            if elems.len() >= 2 {
                let old_idx = elems[1];
                elems[1] = Value::from_i48_unchecked((idx + 1) as i64);
                vm.heap.release(old_idx);
            }
        }
        vm.heap.retain(v);
        Ok(v)
    } else {
        Ok(Value::UNDEF)
    }
}

#[cold]
#[inline(never)]
fn ts_proxy_hash_scalar(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(slot) = proxy_slot(vm, &args) else {
        return Ok(Value::ZERO);
    };
    let len = {
        let d = slot.data.lock().unwrap_or_else(|e| e.into_inner());
        match &*d {
            SharedSlotData::Hash(m) => m.len() as i64,
            _ => 0,
        }
    };
    Ok(Value::from_i48_unchecked(len))
}

// =========================================================================
// threads & threads::shared native helpers (shared ops + OS threads engine)
// =========================================================================

#[cold]
#[inline(never)]
fn mark_shared_id(vm: &mut Vm, id: GcId) {
    let gen = vm.heap.slot_gen(id);
    if vm.shared_ids.len() > 512 {
        let heap = &vm.heap;
        vm.shared_ids
            .retain(|&(gid, g)| heap.is_alive_gen(GcId(gid), g));
    }
    vm.shared_ids.insert((id.0, gen));
}

#[cold]
#[inline(never)]
fn is_shared_id(vm: &Vm, id: GcId) -> bool {
    if shared_id_of_gc_id(vm, id).is_some() {
        return true;
    }
    if vm.shared_ids.is_empty() {
        return false;
    }
    let gen = vm.heap.slot_gen(id);
    vm.shared_ids.contains(&(id.0, gen))
}

#[cold]
#[inline(never)]
fn resolve_share_target(vm: &Vm, v: Value) -> Option<GcId> {
    if let Some(tid) = v.as_ref_target(&vm.heap) {
        if !is_shared_id(vm, tid) {
            if let Some(HeapObj::ScalarCell(inner)) = vm.heap.get(tid) {
                if let Some(inner_tid) = inner.as_ref_target(&vm.heap) {
                    if is_shared_id(vm, inner_tid) {
                        return Some(inner_tid);
                    }
                }
            }
        }
        return Some(tid);
    }
    if let Some(id) = v.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::ScalarCell(_) | HeapObj::Array(_) | HeapObj::Hash(_)) => {
                return Some(id);
            }
            Some(HeapObj::LvalueElem { container, key, .. }) => {
                if key.is_undef() {
                    if let Some(HeapObj::ScalarCell(inner)) = vm.heap.get(*container) {
                        if let Some(tid) = inner.as_ref_target(&vm.heap) {
                            return Some(tid);
                        }
                    }
                    return Some(*container);
                }
                let elem = su_read_slot(vm, v);
                if let Some(tid) = elem.as_ref_target(&vm.heap) {
                    return Some(tid);
                }
                if let Some(eid) = elem.as_heap() {
                    if matches!(
                        vm.heap.get(eid),
                        Some(HeapObj::ScalarCell(_) | HeapObj::Array(_) | HeapObj::Hash(_))
                    ) {
                        return Some(eid);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

#[cold]
#[inline(never)]
fn ts_share(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    if let Some(tid) = resolve_share_target(vm, v) {
        let _ = share_gc_id(vm, tid, true)?;
        if v.as_ref_target(&vm.heap).is_some() {
            vm.heap.retain(v);
            return Ok(v);
        }
        return Ok(vm.heap.alloc_ref(tid));
    }
    vm.heap.retain(v);
    Ok(v)
}

#[cold]
#[inline(never)]
fn ts_is_shared(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    if let Some(tid) = resolve_share_target(vm, v) {
        if let Some(sid) = shared_id_of_gc_id(vm, tid) {
            return Ok(Value::from_i48_unchecked(sid as i64));
        }
        if is_shared_id(vm, tid) {
            return Ok(Value::from_i48_unchecked(tid.0 as i64 + 0x1000_0000));
        }
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn ts_bless_native(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&ref_arg) = args.first() else {
        return Ok(Value::UNDEF);
    };
    if vm.is_lvalue_slot_readonly(ref_arg) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    if let Some(id) = ref_arg.as_heap() {
        if matches!(vm.heap.get(id), Some(HeapObj::ScalarCell(_)))
            && (vm.is_readonly(id) || shared_is_readonly(vm, id))
        {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
    }
    let ref_val = vm.deref_lvalue_owned(ref_arg)?;
    let pkg_name = if let Some(&pv) = args.get(1) {
        let dv = match vm.deref_lvalue_owned(pv) {
            Ok(v) => v,
            Err(e) => {
                vm.heap.release(ref_val);
                return Err(e);
            }
        };
        let s = dv.to_perl_string(&vm.heap, &vm.interner).into_owned();
        vm.heap.release(dv);
        s
    } else {
        vm.interner.resolve(vm.current_package()).to_owned()
    };
    let pkg_sym = vm.interner.intern(&pkg_name);
    if let Some(tid) = ref_val.as_ref_target(&vm.heap) {
        if vm.is_bless_immutable(tid) {
            vm.heap.release(ref_val);
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        vm.heap.set_blessed(tid, Some(pkg_sym));
        if let Some(sid) = shared_id_of_gc_id(vm, tid) {
            if let Some(slot) = vm_shared_store(vm).get_slot(sid) {
                *slot.blessed.lock().unwrap_or_else(|e| e.into_inner()) = Some(pkg_name);
            }
        }
    }
    Ok(ref_val)
}

#[cold]
#[inline(never)]
fn ts_mark_shared(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if let Some(&v) = args.first() {
        if let Some(tid) = resolve_share_target(vm, v) {
            let _ = share_gc_id(vm, tid, false)?;
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn resolve_shared_slot_for_sync(vm: &mut Vm, v: Value) -> VmResult<Arc<SharedSlot>> {
    let Some(tid) = resolve_share_target(vm, v) else {
        return Err(vm.err_at_cur("lock can only be used on shared values"));
    };
    let Some(sid) = shared_id_of_gc_id(vm, tid) else {
        return Err(vm.err_at_cur("lock can only be used on shared values"));
    };
    vm_shared_store(vm)
        .get_slot(sid)
        .ok_or_else(|| vm.err_at_cur("lock can only be used on shared values"))
}

#[cold]
#[inline(never)]
fn ts_lock_impl(vm: &mut Vm, args: Vec<Value>, _guarded: bool) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Err(vm.err_at_cur("lock can only be used on shared values"));
    };
    let Some(tid) = resolve_share_target(vm, v) else {
        return Err(vm.err_at_cur("lock can only be used on shared values"));
    };
    let threads_pkg = vm.interner.intern("threads");
    let create_sym = vm.interner.intern("create");
    let threads_loaded = vm.find_sub_in_pkg(threads_pkg, create_sym).is_some();
    if let Some(sid) = shared_id_of_gc_id(vm, tid) {
        if let Some(slot) = vm_shared_store(vm).get_slot(sid) {
            let owner = current_lock_owner_uid(vm);
            slot.lock_reentrant(owner);
            vm_thread_runtime(vm).held_shared_locks.push(sid);
        }
        sync_shared_scalar_cell(vm, tid);
    } else if threads_loaded {
        return Err(vm.err_at_cur("lock can only be used on shared values"));
    }
    if v.as_ref_target(&vm.heap).is_some() {
        vm.heap.retain(v);
        return Ok(v);
    }
    Ok(vm.heap.alloc_ref(tid))
}

#[cold]
#[inline(never)]
fn ts_copy_export_proto(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() >= 2 {
        let caller = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
        let sym_name = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
        let proto_opt = match sym_name.as_str() {
            "share" | "is_shared" | "lock" => Some(r"\[$@%&*]"),
            _ => None,
        };
        if let Some(proto) = proto_opt {
            let cpkg = vm.interner.intern(&caller);
            let s = vm.interner.intern(&sym_name);
            vm.set_sub_proto_cache(cpkg, s, proto.to_owned());
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn ts_lock(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    ts_lock_impl(vm, args, false)
}

#[cold]
#[inline(never)]
fn ts_lock_acquire(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    ts_lock_impl(vm, args, true)
}

#[cold]
#[inline(never)]
fn ts_lock_release(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut rem = 0u32;
    if let Some(&v) = args.first() {
        if let Some(tid) = resolve_share_target(vm, v) {
            if let Some(sid) = shared_id_of_gc_id(vm, tid) {
                let owner = current_lock_owner_uid(vm);
                if let Some(slot) = vm_shared_store(vm).get_slot(sid) {
                    rem = slot.unlock_one(owner);
                }
                let list = &mut vm_thread_runtime(vm).held_shared_locks;
                if let Some(pos) = list.iter().rposition(|&x| x == sid) {
                    list.remove(pos);
                }
            }
        }
    }
    Ok(Value::from_i48_unchecked(rem as i64))
}

#[cold]
#[inline(never)]
fn ts_lock_count(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if let Some(&v) = args.first() {
        if let Some(tid) = resolve_share_target(vm, v) {
            if let Some(sid) = shared_id_of_gc_id(vm, tid) {
                if let Some(slot) = vm_shared_store(vm).get_slot(sid) {
                    return Ok(Value::from_i48_unchecked(slot.lock_depth() as i64));
                }
            }
        }
    }
    Ok(Value::ZERO)
}

#[cold]
#[inline(never)]
fn ts_cond_unlock(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::ZERO);
    };
    if let Some(tid) = resolve_share_target(vm, v) {
        if let Some(sid) = shared_id_of_gc_id(vm, tid) {
            let owner = current_lock_owner_uid(vm);
            if let Some(slot) = vm_shared_store(vm).get_slot(sid) {
                let prev = slot.unlock_all_for_owner(owner);
                return Ok(Value::from_i48_unchecked(prev as i64));
            }
        }
    }
    Ok(Value::ZERO)
}

#[cold]
#[inline(never)]
fn ts_cond_relock(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::ONE);
    };
    let count = args.get(1).copied().map(|x| x.to_i64(&vm.heap)).unwrap_or(1).max(1) as u32;
    if let Some(tid) = resolve_share_target(vm, v) {
        if let Some(sid) = shared_id_of_gc_id(vm, tid) {
            let owner = current_lock_owner_uid(vm);
            if let Some(slot) = vm_shared_store(vm).get_slot(sid) {
                slot.relock_with_depth(owner, count);
            }
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn ts_cond_wait_native(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&cond_v) = args.first() else {
        return Err(vm.err_at_cur("cond_wait requires a shared variable"));
    };
    let lock_v = args.get(1).copied().unwrap_or(cond_v);
    let cond_slot = resolve_shared_slot_for_sync(vm, cond_v)?;
    let lock_slot = resolve_shared_slot_for_sync(vm, lock_v)?;
    let owner = current_lock_owner_uid(vm);
    cond_slot
        .cond_wait(&lock_slot, owner)
        .map_err(|msg| vm.err_at_cur(&msg))?;
    if let Some(tid) = resolve_share_target(vm, cond_v) {
        sync_shared_scalar_cell(vm, tid);
    }
    if let Some(tid) = resolve_share_target(vm, lock_v) {
        sync_shared_scalar_cell(vm, tid);
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn ts_cond_timedwait_native(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&cond_v) = args.first() else {
        return Err(vm.err_at_cur("cond_timedwait requires a shared variable"));
    };
    let abs_secs = args
        .get(1)
        .copied()
        .map(|v| v.to_f64(&vm.heap))
        .unwrap_or(0.0);
    let lock_v = args.get(2).copied().unwrap_or(cond_v);
    let cond_slot = resolve_shared_slot_for_sync(vm, cond_v)?;
    let lock_slot = resolve_shared_slot_for_sync(vm, lock_v)?;
    let owner = current_lock_owner_uid(vm);
    let signaled = cond_slot
        .cond_timedwait(&lock_slot, owner, abs_secs)
        .map_err(|msg| vm.err_at_cur(&msg))?;
    if let Some(tid) = resolve_share_target(vm, cond_v) {
        sync_shared_scalar_cell(vm, tid);
    }
    if let Some(tid) = resolve_share_target(vm, lock_v) {
        sync_shared_scalar_cell(vm, tid);
    }
    Ok(if signaled { Value::ONE } else { Value::UNDEF })
}

#[cold]
#[inline(never)]
fn ts_cond_signal_native(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if let Some(&v) = args.first() {
        let slot = resolve_shared_slot_for_sync(vm, v)?;
        slot.cond_signal();
        if let Some(tid) = resolve_share_target(vm, v) {
            sync_shared_scalar_cell(vm, tid);
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn ts_cond_broadcast_native(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if let Some(&v) = args.first() {
        let slot = resolve_shared_slot_for_sync(vm, v)?;
        slot.cond_broadcast();
        if let Some(tid) = resolve_share_target(vm, v) {
            sync_shared_scalar_cell(vm, tid);
        }
    }
    Ok(Value::ONE)
}

// =========================================================================
// GAP-04: True Concurrent OS Threads (`ThreadClonePacket` + `ThreadReturnPacket`)
// =========================================================================

#[cfg(not(target_arch = "wasm32"))]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum ThreadCtx {
    List,
    Scalar,
    Void,
}

#[cfg(not(target_arch = "wasm32"))]
impl ThreadCtx {
    #[cold]
    #[inline(never)]
    fn as_str(self) -> &'static str {
        match self {
            ThreadCtx::List => "list",
            ThreadCtx::Scalar => "scalar",
            ThreadCtx::Void => "void",
        }
    }

    #[cold]
    #[inline(never)]
    fn to_vm_context(self) -> Context {
        match self {
            ThreadCtx::List => Context::List,
            ThreadCtx::Scalar => Context::Scalar,
            ThreadCtx::Void => Context::Void,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct SnapCompiledSub {
    id: u32,
    name: SymId,
    package: SymId,
    ops: Vec<Op>,
    lines: Vec<u32>,
    const_vals: Vec<Value>,
    const_strs: Vec<String>,
    const_str_vals: Vec<Value>,
    const_dedup: Option<Box<ConstDedup>>,
    regex_specs: Vec<(String, String)>,
    regexes_len: usize,
    re_code_subs: Option<Box<Vec<Vec<crate::bytecode::ReCodeSubDesc>>>>,
    sub_protos: Vec<u32>,
    upvalues: Vec<UpvalDesc>,
    eval_envs: Vec<Vec<EvalLocalDesc>>,
    loop_table: Vec<LoopEntry>,
    num_regs: u16,
    is_eval: bool,
    uses_match_vars: bool,
    leaf_method: Option<Box<LeafMethod>>,
    forward_method: Option<(SymId, bool)>,
    is_const_sub: bool,
    is_method: bool,
    file: SymId,
    file_ranges: Vec<(u32, String)>,
    hint_ranges: Vec<(u32, u32)>,
    proto: Option<String>,
    uses_warnings: bool,
    warnings_mask: u32,
    uses_utf8: bool,
    uses_bytes: bool,
    default_package: SymId,
    local_var_names: Option<Box<Vec<(u16, String)>>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl SnapCompiledSub {
    #[cold]
    #[inline(never)]
    fn from_sub(sub: &CompiledSub) -> Self {
        Self {
            id: sub.id,
            name: sub.name,
            package: sub.package,
            ops: sub.ops.clone(),
            lines: sub.lines.clone(),
            const_vals: sub.const_vals.clone(),
            const_strs: sub.const_strs.clone(),
            const_str_vals: sub.const_str_vals.clone(),
            const_dedup: sub.const_dedup.clone(),
            regex_specs: sub.regex_specs.clone(),
            regexes_len: sub.regexes.len(),
            re_code_subs: sub.re_code_subs.clone(),
            sub_protos: sub.sub_protos.clone(),
            upvalues: sub.upvalues.clone(),
            eval_envs: sub.eval_envs.clone(),
            loop_table: sub.loop_table.clone(),
            num_regs: sub.num_regs,
            is_eval: sub.is_eval,
            uses_match_vars: sub.uses_match_vars,
            leaf_method: sub.leaf_method.clone(),
            forward_method: sub.forward_method,
            is_const_sub: sub.is_const_sub,
            is_method: sub.is_method,
            file: sub.file,
            file_ranges: sub.file_ranges.clone(),
            hint_ranges: sub.hint_ranges.clone(),
            proto: sub.proto.clone(),
            uses_warnings: sub.uses_warnings,
            warnings_mask: sub.warnings_mask,
            uses_utf8: sub.uses_utf8,
            uses_bytes: sub.uses_bytes,
            default_package: sub.default_package,
            local_var_names: sub.local_var_names.clone(),
        }
    }

    #[cold]
    #[inline(never)]
    fn empty_stub(sub: &CompiledSub) -> Self {
        Self {
            id: sub.id,
            name: sub.name,
            package: sub.package,
            ops: Vec::new(),
            lines: Vec::new(),
            const_vals: Vec::new(),
            const_strs: Vec::new(),
            const_str_vals: Vec::new(),
            const_dedup: None,
            regex_specs: Vec::new(),
            regexes_len: 0,
            re_code_subs: None,
            sub_protos: Vec::new(),
            upvalues: Vec::new(),
            eval_envs: Vec::new(),
            loop_table: Vec::new(),
            num_regs: 0,
            is_eval: sub.is_eval,
            uses_match_vars: false,
            leaf_method: None,
            forward_method: None,
            is_const_sub: false,
            is_method: sub.is_method,
            file: sub.file,
            file_ranges: Vec::new(),
            hint_ranges: Vec::new(),
            proto: None,
            uses_warnings: false,
            warnings_mask: 0,
            uses_utf8: false,
            uses_bytes: false,
            default_package: sub.default_package,
            local_var_names: None,
        }
    }

    #[cold]
    #[inline(never)]
    fn into_sub(self) -> CompiledSub {
        CompiledSub {
            id: self.id,
            name: self.name,
            package: self.package,
            ops: self.ops,
            lines: self.lines,
            const_vals: self.const_vals,
            const_strs: self.const_strs,
            const_str_vals: self.const_str_vals,
            const_dedup: self.const_dedup,
            regex_specs: self.regex_specs,
            regexes: vec![None; self.regexes_len],
            re_code_subs: self.re_code_subs,
            sub_protos: self.sub_protos,
            upvalues: self.upvalues,
            eval_envs: self.eval_envs,
            loop_table: self.loop_table,
            num_regs: self.num_regs,
            is_eval: self.is_eval,
            uses_match_vars: self.uses_match_vars,
            leaf_method: self.leaf_method,
            forward_method: self.forward_method,
            is_const_sub: self.is_const_sub,
            is_method: self.is_method,
            file: self.file,
            file_ranges: self.file_ranges,
            hint_ranges: self.hint_ranges,
            proto: self.proto,
            uses_warnings: self.uses_warnings,
            warnings_mask: self.warnings_mask,
            uses_utf8: self.uses_utf8,
            uses_bytes: self.uses_bytes,
            default_package: self.default_package,
            local_var_names: self.local_var_names,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct ThreadClonePacket {
    thread_group_id: u64,
    tid: i64,
    ctx: ThreadCtx,
    entry_code: Option<Value>,
    entry_args: Vec<Value>,
    parent_dyn_intern_len: usize,
    parent_subs_len: usize,
    capture_io: bool,
    sysops: Arc<dyn SysOps>,
    budget: ResourceBudget,
    shared_store: Arc<SharedStore>,
    thread_group: Arc<ThreadGroupState>,
    user_prop_registry: Arc<UserPropRegistry>,
    builtin_prop_ranges: Arc<Mutex<HashMap<String, Vec<(u32, u32)>>>>,

    heap_snap: HeapSnapshot,
    intern_dyn_strings: Vec<String>,
    subs: Vec<SnapCompiledSub>,
    stashes: HashMap<(SymId, SymId), GcId>,
    stash_hashes: HashMap<GcId, (SymId, u32)>,
    detached_globs: HashMap<(SymId, SymId), GcId>,
    detached_stashes: HashMap<GcId, Vec<(String, SymId, GcId)>>,
    stash_alias_groups: Vec<Vec<String>>,
    sig_hash_id: GcId,
    plus_hash_id: GcId,
    minus_hash_id: GcId,
    capture_hash_id: GcId,
    capture_all_hash_id: GcId,
    a_cell: GcId,
    b_cell: GcId,
    irs_cell: GcId,
    underscore_cell: GcId,
    lineno_cell: GcId,
    eval_err_cell: GcId,
    native_entries: Vec<SubEntry>,
    utf8_sym: SymId,
    re_sym: SymId,
    utf8_loaded: bool,
    re_loaded: bool,
    universal_loaded: bool,
    exec_name_loaded: bool,
    perl_ver_loaded: bool,
    isa_epoch: u64,
    pkg_gens: HashMap<SymId, u64>,
    isa_array_pkgs: HashMap<GcId, Vec<SymId>>,
    taint_mode: i8,
    unicode_flags: u32,
    main_file_name: String,
    disable_jit: bool,
    inc_loaded: HashMap<String, Value>,
    uses_match_vars: bool,
    env_loaded: bool,
    sig_loaded: bool,
    end_ids: Vec<u32>,
    data_io: Option<GcId>,
    selected_fh: Option<GcId>,
    last_read_io: Option<GcId>,
    selected_fh_ret: Option<Value>,
    max_output_bytes: Option<usize>,
    rng_state: u64,
    rng_seeded: bool,
    argv_io: Option<GcId>,
    inplace_ext: Option<String>,
    current_pkg: SymId,
    overloads: HashMap<(SymId, String), Value>,
    tied_scalars: Vec<(GcId, Value)>,
    tied_arrays: Vec<(GcId, Value)>,
    tied_hashes: Vec<(GcId, Value)>,
    tied_handles: HashMap<GcId, Value>,
    imported_cvs: HashSet<(SymId, SymId)>,
    hint_snapshots: Vec<(i64, Vec<(String, Value)>)>,
    mro_c3_pkgs: HashSet<SymId>,
    regex_scalars: HashMap<GcId, Value>,
    formats: HashMap<(SymId, SymId), Value>,
    const_subs: HashSet<(SymId, SymId)>,
    eval_seq: u64,
    has_sig_handlers: bool,
    next_method_sym: SymId,
    maybe_next_method_sym: SymId,
    isa_array_ids: HashSet<GcId>,
    isa_array_mask: u64,
    deleted_array_slots: HashMap<GcId, HashSet<usize>>,
    readonly_ids: HashMap<GcId, u32>,
    protected_const_ids: HashSet<(GcId, u32)>,
    readonly_hash_keys: HashSet<(GcId, u32, String)>,
    restricted_hashes: HashMap<(GcId, u32), HashSet<String>>,
    readonly_array_elems: HashSet<(GcId, u32, usize)>,
    os_err_hash_id: GcId,
    sv_yes_cell: Option<GcId>,
    sv_no_cell: Option<GcId>,
    sv_undef_cell: Option<GcId>,
    has_arg_lvalue_writer: bool,
    has_svreadonly: bool,
    anonymized_stashes: HashSet<SymId>,
    materialized_gvs: HashSet<(SymId, SymId)>,
    initial_current_sub: bool,
    initial_bitwise: bool,
    initial_mro_c3: bool,
    has_lvalue_substr: bool,
    open_in_layer: Option<String>,
    open_out_layer: Option<String>,
    taint_latch: bool,
    taint_env_seeded: bool,
    env_hash_id: GcId,
    orig_env_id: Option<GcId>,
    tainted_exec: bool,
    last_captures_tainted: bool,
    last_dyn_regex_tainted: bool,
    taint_table_ids: Vec<GcId>,
    taint_table_bits: Vec<u64>,
    re_eval_trusted_qrs: Vec<(GcId, u32)>,
    has_re_eval_trusted_qrs: bool,
    format_ids: HashSet<(GcId, u32)>,
    elem_ref_cells: HashMap<(GcId, u32, u64), (GcId, u32)>,
    sub_proto_cache: HashMap<(SymId, SymId), String>,
    re_debug: bool,
    warnings_all_forced: bool,

    utf8_flagged: Vec<(u32, u32)>,
    attr_registry: Vec<((u32, u32), Vec<String>)>,
    threads_internal_globs: Vec<(u32, u32)>,
    shared_proxy_caps: Vec<((GcId, u32), (SharedId, u8, GcId))>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
enum RetVal {
    Inline { val: Value, tainted: bool },
    Node(usize),
}

#[cfg(not(target_arch = "wasm32"))]
enum RetNode {
    Str {
        text: String,
        utf8: bool,
        vstring: bool,
        tainted: bool,
        blessed: Option<String>,
    },
    BigInt {
        val: i128,
        tainted: bool,
        blessed: Option<String>,
    },
    ScalarCell {
        inner: RetVal,
        shared_id: Option<SharedId>,
        tainted: bool,
        blessed: Option<String>,
    },
    Array {
        elems: Vec<RetVal>,
        shared_id: Option<SharedId>,
        tainted: bool,
        blessed: Option<String>,
    },
    Hash {
        entries: Vec<(String, RetVal)>,
        shared_id: Option<SharedId>,
        tainted: bool,
        blessed: Option<String>,
    },
    Ref {
        target: usize,
        tainted: bool,
        blessed: Option<String>,
    },
    WeakRef {
        target: Option<usize>,
    },
    Regex {
        pattern: String,
        flags: RegexFlags,
        tainted: bool,
        blessed: Option<String>,
        has_code_eval: bool,
        code_closures: Vec<(usize, bool, bool)>,
        raw_code_blocks: Vec<(String, bool, bool)>,
    },
    Glob {
        pkg_name: String,
        name: String,
    },
    Closure {
        func_id: u32,
        upvalues: Vec<usize>,
        pkg_name: String,
        tainted: bool,
        blessed: Option<String>,
    },
}

#[cfg(not(target_arch = "wasm32"))]
struct ThreadReturnPacket {
    parent_dyn_intern_len: usize,
    parent_subs_len: usize,
    new_intern_strings: Vec<String>,
    new_subs: Vec<SnapCompiledSub>,
    nodes: Vec<RetNode>,
    roots: Vec<RetVal>,
    captured_stdout: Vec<u8>,
    captured_stderr: Vec<u8>,
}

#[cfg(not(target_arch = "wasm32"))]
enum ThreadOutcome {
    Returned(ThreadReturnPacket),
    ExitedCleanly {
        captured_stdout: Vec<u8>,
        captured_stderr: Vec<u8>,
    },
    Died {
        #[allow(dead_code)]
        err: String,
        captured_stdout: Vec<u8>,
        captured_stderr: Vec<u8>,
    },
}

#[cfg(not(target_arch = "wasm32"))]
struct OsThreadState {
    tid: i64,
    ctx: ThreadCtx,
    detached: AtomicBool,
    joined: AtomicBool,
    finished: AtomicBool,
    error: Mutex<Option<String>>,
    outcome: Mutex<Option<ThreadOutcome>>,
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

#[cfg(not(target_arch = "wasm32"))]
struct ThreadGroupState {
    next_tid: PortableAtomicI64,
    threads: RwLock<HashMap<i64, Arc<OsThreadState>>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl ThreadGroupState {
    #[cold]
    #[inline(never)]
    fn new() -> Self {
        Self {
            next_tid: PortableAtomicI64::new(1),
            threads: RwLock::new(HashMap::new()),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
#[inline(never)]
fn vm_thread_group(vm: &mut Vm) -> Arc<ThreadGroupState> {
    Arc::clone(&vm_thread_runtime(vm).thread_group)
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
#[inline(never)]
fn snapshot_vm_for_thread(
    vm: &mut Vm,
    entry_code: Option<Value>,
    entry_args: Vec<Value>,
    tid: i64,
    ctx: ThreadCtx,
) -> ThreadClonePacket {
    // Retain entry_code & entry_args in parent heap so snapshot carries live refs;
    // release them back in parent right after `snapshot_cold()`.
    if let Some(c) = entry_code {
        vm.heap.retain(c);
    }
    for &a in &entry_args {
        vm.heap.retain(a);
    }

    let (group_id, shared_store, thread_group, user_prop_registry, builtin_prop_ranges) = {
        let rt = vm_thread_runtime(vm);
        (
            rt.group_id,
            Arc::clone(&rt.shared_store),
            Arc::clone(&rt.thread_group),
            Arc::clone(&rt.user_prop_registry),
            Arc::clone(&rt.builtin_prop_ranges),
        )
    };
    let intern_dyn_strings = vm.interner.snapshot_dynamic_strings();
    let parent_dyn_intern_len = intern_dyn_strings.len();
    let parent_subs_len = vm.subs.len();
    let limit = (vm.heap.stats.peak_live_objects as u32).saturating_add(64);
    let subs: Vec<SnapCompiledSub> = if parent_subs_len > 256 {
        let mut reachable = vec![false; parent_subs_len];
        let mut work: Vec<u32> = Vec::with_capacity(64);
        for f in &vm.frames {
            let fid = f.func_id;
            if (fid & 0x8000_0000) == 0 && (fid as usize) < parent_subs_len && !reachable[fid as usize] {
                reachable[fid as usize] = true;
                work.push(fid);
            }
        }
        for &eid in &vm.end_ids {
            if (eid & 0x8000_0000) == 0 && (eid as usize) < parent_subs_len && !reachable[eid as usize] {
                reachable[eid as usize] = true;
                work.push(eid);
            }
        }
        for idx in 0..limit {
            if let Some(HeapObj::Closure { func_id, .. }) = vm.heap.get(GcId(idx)) {
                let fid = *func_id;
                if (fid & 0x8000_0000) == 0 && (fid as usize) < parent_subs_len && !reachable[fid as usize] {
                    reachable[fid as usize] = true;
                    work.push(fid);
                }
            }
        }
        while let Some(fid) = work.pop() {
            for &child in &vm.subs[fid as usize].sub_protos {
                if (child & 0x8000_0000) == 0 && (child as usize) < parent_subs_len && !reachable[child as usize] {
                    reachable[child as usize] = true;
                    work.push(child);
                }
            }
            if let Some(ref rcs) = vm.subs[fid as usize].re_code_subs {
                for list in rcs.iter() {
                    for desc in list {
                        let child = desc.func_id;
                        if (child & 0x8000_0000) == 0 && (child as usize) < parent_subs_len && !reachable[child as usize] {
                            reachable[child as usize] = true;
                            work.push(child);
                        }
                    }
                }
            }
        }
        vm.subs
            .iter()
            .enumerate()
            .map(|(i, s)| {
                if reachable[i] {
                    SnapCompiledSub::from_sub(s)
                } else {
                    SnapCompiledSub::empty_stub(s)
                }
            })
            .collect()
    } else {
        vm.subs.iter().map(SnapCompiledSub::from_sub).collect()
    };
    let mut tied_scalars = Vec::new();
    if !vm.tied_scalars.is_empty() {
        for idx in 0..limit {
            let id = GcId(idx);
            if let Some(obj) = vm.tied_scalars.get_live(id, &vm.heap) {
                tied_scalars.push((id, obj));
            }
        }
    }
    let mut tied_arrays = Vec::new();
    if !vm.tied_arrays.is_empty() {
        for idx in 0..limit {
            let id = GcId(idx);
            if let Some(obj) = vm.tied_arrays.get_live(id, &vm.heap) {
                tied_arrays.push((id, obj));
            }
        }
    }
    let mut tied_hashes = Vec::new();
    if !vm.tied_hashes.is_empty() {
        for idx in 0..limit {
            let id = GcId(idx);
            if let Some(obj) = vm.tied_hashes.get_live(id, &vm.heap) {
                tied_hashes.push((id, obj));
            }
        }
    }

    let mut utf8_flagged_set: HashSet<(u32, u32)> = vm
        .utf8_flagged
        .iter()
        .copied()
        .filter(|&(gid, g)| vm.heap.is_alive_gen(GcId(gid), g))
        .collect();
    for &(gid, g) in &vm.cold_extra.borrow().glob_ref_taken {
        if vm.heap.is_alive_gen(gid, g) && matches!(vm.heap.get(gid), Some(HeapObj::Str(_))) {
            utf8_flagged_set.insert((gid.0, g));
        }
    }
    let utf8_flagged: Vec<(u32, u32)> = utf8_flagged_set.into_iter().collect();
    let attr_registry: Vec<((u32, u32), Vec<String>)> = vm
        .attr_registry
        .iter()
        .filter(|(&(gid, g), _)| gid == u32::MAX || vm.heap.is_alive_gen(GcId(gid), g))
        .map(|(&(gid, g), attrs)| ((gid, g), attrs.clone()))
        .collect();
    let threads_internal_globs: Vec<(u32, u32)> = vm
        .ext_state::<HashSet<(u32, u32)>>(EXT_KEY_THREADS_INTERNAL_GLOBS)
        .map(|set| {
            set.iter()
                .copied()
                .filter(|&(gid, g)| vm.heap.is_alive_gen(GcId(gid), g))
                .collect()
        })
        .unwrap_or_default();
    let shared_proxy_caps: Vec<((GcId, u32), (SharedId, u8, GcId))> = vm
        .ext_state::<SharedProxyCapMap>(EXT_KEY_SHARED_PROXY_CAPS)
        .map(|m| {
            m.iter()
                .filter(|&(&(pid, g), _)| vm.heap.is_alive_gen(pid, g))
                .map(|(&k, &v)| (k, v))
                .collect()
        })
        .unwrap_or_default();

    let heap_snap = vm.heap.snapshot_cold();

    // Release temporary retains on parent heap.
    if let Some(c) = entry_code {
        vm.heap.release(c);
    }
    for &a in &entry_args {
        vm.heap.release(a);
    }

    ThreadClonePacket {
        thread_group_id: group_id,
        tid,
        ctx,
        entry_code,
        entry_args,
        parent_dyn_intern_len,
        parent_subs_len,
        capture_io: vm.capture_stdout.is_some() || vm.capture_stderr.is_some(),
        sysops: Arc::clone(&vm.sysops),
        budget: vm.budget.clone(),
        shared_store,
        thread_group,
        user_prop_registry,
        builtin_prop_ranges,
        heap_snap,
        intern_dyn_strings,
        subs,
        stashes: vm.stashes.iter().map(|(&k, &v)| (k, v)).collect(),
        stash_hashes: vm.stash_hashes.iter().map(|(&k, &v)| (k, v)).collect(),
        detached_globs: vm.detached_globs.iter().map(|(&k, &v)| (k, v)).collect(),
        detached_stashes: vm.detached_stashes.iter().map(|(&k, v)| (k, v.clone())).collect(),
        stash_alias_groups: vm.stash_alias_groups.clone(),
        sig_hash_id: vm.sig_hash_id,
        plus_hash_id: vm.plus_hash_id,
        minus_hash_id: vm.minus_hash_id,
        capture_hash_id: vm.capture_hash_id,
        capture_all_hash_id: vm.capture_all_hash_id,
        a_cell: vm.a_cell,
        b_cell: vm.b_cell,
        irs_cell: vm.irs_cell,
        underscore_cell: vm.underscore_cell,
        lineno_cell: vm.lineno_cell,
        eval_err_cell: vm.eval_err_cell,
        native_entries: vm.native_entries.clone(),
        utf8_sym: vm.utf8_sym,
        re_sym: vm.re_sym,
        utf8_loaded: vm.utf8_loaded,
        re_loaded: vm.re_loaded,
        universal_loaded: vm.universal_loaded,
        exec_name_loaded: vm.exec_name_loaded,
        perl_ver_loaded: vm.perl_ver_loaded,
        isa_epoch: vm.isa_epoch,
        pkg_gens: vm.pkg_gens.iter().map(|(&k, &v)| (k, v)).collect(),
        isa_array_pkgs: vm.isa_array_pkgs.iter().map(|(&k, v)| (k, v.clone())).collect(),
        taint_mode: vm.taint_mode,
        unicode_flags: vm.unicode_flags,
        main_file_name: vm.main_file_name.clone(),
        disable_jit: vm.disable_jit,
        inc_loaded: vm.inc_loaded.iter().map(|(k, &v)| (k.clone(), v)).collect(),
        uses_match_vars: vm.uses_match_vars,
        env_loaded: vm.env_loaded,
        sig_loaded: vm.sig_loaded,
        end_ids: vm.end_ids.clone(),
        data_io: vm.data_io,
        selected_fh: vm.selected_fh,
        last_read_io: vm.last_read_io,
        selected_fh_ret: vm.selected_fh_ret,
        max_output_bytes: vm.max_output_bytes,
        rng_state: vm.rng_state.wrapping_add((tid as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
        rng_seeded: vm.rng_seeded,
        argv_io: vm.argv_io,
        inplace_ext: vm.inplace_ext.clone(),
        current_pkg: vm.current_pkg,
        overloads: vm.overloads.iter().map(|(k, &v)| (k.clone(), v)).collect(),
        tied_scalars,
        tied_arrays,
        tied_hashes,
        tied_handles: vm.tied_handles.iter().map(|(&k, &v)| (k, v)).collect(),
        imported_cvs: vm.imported_cvs.iter().copied().collect(),
        hint_snapshots: vm.hint_snapshots.clone(),
        mro_c3_pkgs: vm.mro_c3_pkgs.iter().copied().collect(),
        regex_scalars: vm.regex_scalars.iter().map(|(&k, &v)| (k, v)).collect(),
        formats: vm.formats.iter().map(|(&k, &v)| (k, v)).collect(),
        const_subs: vm.const_subs.iter().copied().collect(),
        eval_seq: vm.eval_seq,
        has_sig_handlers: vm.has_sig_handlers,
        next_method_sym: vm.next_method_sym,
        maybe_next_method_sym: vm.maybe_next_method_sym,
        isa_array_ids: vm.isa_array_ids.iter().copied().collect(),
        isa_array_mask: vm.isa_array_mask,
        deleted_array_slots: vm
            .deleted_array_slots
            .iter()
            .map(|(&k, v)| (k, v.iter().copied().collect()))
            .collect(),
        readonly_ids: vm.readonly_ids.iter().map(|(&k, &v)| (k, v)).collect(),
        protected_const_ids: vm.protected_const_ids.iter().copied().collect(),
        readonly_hash_keys: vm.readonly_hash_keys.iter().cloned().collect(),
        restricted_hashes: vm
            .restricted_hashes
            .iter()
            .map(|(&k, v)| (k, v.iter().cloned().collect()))
            .collect(),
        readonly_array_elems: vm.readonly_array_elems.iter().copied().collect(),
        os_err_hash_id: vm.os_err_hash_id,
        sv_yes_cell: vm.sv_yes_cell,
        sv_no_cell: vm.sv_no_cell,
        sv_undef_cell: vm.sv_undef_cell,
        has_arg_lvalue_writer: vm.has_arg_lvalue_writer,
        has_svreadonly: vm.has_svreadonly,
        anonymized_stashes: vm.anonymized_stashes.iter().copied().collect(),
        materialized_gvs: vm.materialized_gvs.iter().copied().collect(),
        initial_current_sub: vm.initial_current_sub,
        initial_bitwise: vm.initial_bitwise,
        initial_mro_c3: vm.initial_mro_c3,
        has_lvalue_substr: vm.has_lvalue_substr,
        open_in_layer: vm.open_in_layer.clone(),
        open_out_layer: vm.open_out_layer.clone(),
        taint_latch: vm.taint_latch,
        taint_env_seeded: vm.taint_env_seeded,
        env_hash_id: vm.env_hash_id,
        orig_env_id: vm.orig_env_id,
        tainted_exec: vm.tainted_exec,
        last_captures_tainted: vm.last_captures_tainted,
        last_dyn_regex_tainted: vm.last_dyn_regex_tainted,
        taint_table_ids: vm.taint_table.tainted_ids.iter().copied().collect(),
        taint_table_bits: vm.taint_table.tainted_bits.iter().copied().collect(),
        re_eval_trusted_qrs: vm.re_eval_trusted_qrs.borrow().iter().copied().collect(),
        has_re_eval_trusted_qrs: vm.has_re_eval_trusted_qrs.get(),
        format_ids: vm.format_ids.iter().copied().collect(),
        elem_ref_cells: vm.elem_ref_cells.iter().map(|(&k, &v)| (k, v)).collect(),
        sub_proto_cache: vm.sub_proto_cache.iter().map(|(&k, v)| (k, v.clone())).collect(),
        re_debug: vm.re_debug,
        warnings_all_forced: vm.warnings_all_forced,
        utf8_flagged,
        attr_registry,
        threads_internal_globs,
        shared_proxy_caps,
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
#[inline(never)]
fn restore_vm_from_clone_packet(pkt: ThreadClonePacket) -> (Vm, Option<Value>, Vec<Value>, usize, usize) {
    let interner = Interner::from_dynamic_strings(pkt.intern_dyn_strings);
    let mut vm = Vm::new_with_interner(interner);
    vm.sysops = pkt.sysops;
    vm.budget = pkt.budget;
    vm.heap = Heap::from_snapshot_cold(pkt.heap_snap);
    vm.heap.set_sysops(Arc::clone(&vm.sysops));
    vm.subs = pkt.subs.into_iter().map(SnapCompiledSub::into_sub).collect();
    vm.stashes = pkt.stashes.into_iter().collect();
    vm.stash_hashes = pkt.stash_hashes.into_iter().collect();
    vm.detached_globs = pkt.detached_globs.into_iter().collect();
    vm.detached_stashes = pkt.detached_stashes.into_iter().collect();
    vm.stash_alias_groups = pkt.stash_alias_groups;
    vm.sig_hash_id = pkt.sig_hash_id;
    vm.plus_hash_id = pkt.plus_hash_id;
    vm.minus_hash_id = pkt.minus_hash_id;
    vm.capture_hash_id = pkt.capture_hash_id;
    vm.capture_all_hash_id = pkt.capture_all_hash_id;
    vm.a_cell = pkt.a_cell;
    vm.b_cell = pkt.b_cell;
    vm.irs_cell = pkt.irs_cell;
    vm.underscore_cell = pkt.underscore_cell;
    vm.lineno_cell = pkt.lineno_cell;
    vm.eval_err_cell = pkt.eval_err_cell;
    vm.native_entries = pkt.native_entries;
    vm.utf8_sym = pkt.utf8_sym;
    vm.re_sym = pkt.re_sym;
    vm.utf8_loaded = pkt.utf8_loaded;
    vm.re_loaded = pkt.re_loaded;
    vm.universal_loaded = pkt.universal_loaded;
    vm.exec_name_loaded = pkt.exec_name_loaded;
    vm.perl_ver_loaded = pkt.perl_ver_loaded;
    vm.isa_epoch = pkt.isa_epoch;
    vm.pkg_gens = pkt.pkg_gens.into_iter().collect();
    vm.isa_array_pkgs = pkt.isa_array_pkgs.into_iter().collect();
    vm.taint_mode = pkt.taint_mode;
    vm.unicode_flags = pkt.unicode_flags;
    vm.main_file_name = pkt.main_file_name;
    vm.disable_jit = pkt.disable_jit;
    vm.inc_loaded = pkt.inc_loaded.into_iter().collect();
    vm.uses_match_vars = pkt.uses_match_vars;
    vm.env_loaded = pkt.env_loaded;
    vm.sig_loaded = pkt.sig_loaded;
    vm.end_ids = pkt.end_ids;
    vm.data_io = pkt.data_io;
    vm.selected_fh = pkt.selected_fh;
    vm.last_read_io = pkt.last_read_io;
    vm.selected_fh_ret = pkt.selected_fh_ret;
    vm.max_output_bytes = pkt.max_output_bytes;
    vm.rng_state = pkt.rng_state;
    vm.rng_seeded = pkt.rng_seeded;
    vm.argv_io = pkt.argv_io;
    vm.inplace_ext = pkt.inplace_ext;
    vm.current_pkg = pkt.current_pkg;
    vm.overloads = pkt.overloads.into_iter().collect();
    for (id, obj) in pkt.tied_scalars {
        vm.tied_scalars.insert_live(id, obj, &vm.heap);
    }
    for (id, obj) in pkt.tied_arrays {
        vm.tied_arrays.insert_live(id, obj, &vm.heap);
    }
    for (id, obj) in pkt.tied_hashes {
        vm.tied_hashes.insert_live(id, obj, &vm.heap);
    }
    vm.tied_handles = pkt.tied_handles.into_iter().collect();
    vm.imported_cvs = pkt.imported_cvs.into_iter().collect();
    vm.hint_snapshots = pkt.hint_snapshots;
    vm.mro_c3_pkgs = pkt.mro_c3_pkgs.into_iter().collect();
    vm.regex_scalars = pkt.regex_scalars.into_iter().collect();
    vm.formats = pkt.formats.into_iter().collect();
    vm.const_subs = pkt.const_subs.into_iter().collect();
    vm.eval_seq = pkt.eval_seq;
    vm.has_sig_handlers = pkt.has_sig_handlers;
    vm.next_method_sym = pkt.next_method_sym;
    vm.maybe_next_method_sym = pkt.maybe_next_method_sym;
    vm.isa_array_ids = pkt.isa_array_ids.into_iter().collect();
    vm.isa_array_mask = pkt.isa_array_mask;
    vm.deleted_array_slots = pkt
        .deleted_array_slots
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();
    vm.readonly_ids = pkt.readonly_ids.into_iter().collect();
    vm.protected_const_ids = pkt.protected_const_ids.into_iter().collect();
    vm.readonly_hash_keys = pkt.readonly_hash_keys.into_iter().collect();
    vm.restricted_hashes = pkt
        .restricted_hashes
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();
    vm.readonly_array_elems = pkt.readonly_array_elems.into_iter().collect();
    vm.prune_readonly_hash_keys();
    vm.prune_restricted_hashes();
    vm.prune_readonly_array_elems();
    vm.os_err_hash_id = pkt.os_err_hash_id;
    vm.sv_yes_cell = pkt.sv_yes_cell;
    vm.sv_no_cell = pkt.sv_no_cell;
    vm.sv_undef_cell = pkt.sv_undef_cell;
    vm.has_arg_lvalue_writer = pkt.has_arg_lvalue_writer;
    vm.has_svreadonly = pkt.has_svreadonly;
    vm.anonymized_stashes = pkt.anonymized_stashes.into_iter().collect();
    vm.materialized_gvs = pkt.materialized_gvs.into_iter().collect();
    vm.initial_current_sub = pkt.initial_current_sub;
    vm.initial_bitwise = pkt.initial_bitwise;
    vm.initial_mro_c3 = pkt.initial_mro_c3;
    vm.has_lvalue_substr = pkt.has_lvalue_substr;
    vm.open_in_layer = pkt.open_in_layer;
    vm.open_out_layer = pkt.open_out_layer;
    vm.taint_latch = pkt.taint_latch;
    vm.taint_env_seeded = pkt.taint_env_seeded;
    vm.env_hash_id = pkt.env_hash_id;
    vm.orig_env_id = pkt.orig_env_id;
    if vm.taint_mode != 0 && vm.orig_env_id.is_none() {
        let env_id = vm.get_global_hash(SymId::MAIN, SymId::ENV);
        vm.orig_env_id = Some(env_id);
    }
    vm.tainted_exec = pkt.tainted_exec;
    vm.last_captures_tainted = pkt.last_captures_tainted;
    vm.last_dyn_regex_tainted = pkt.last_dyn_regex_tainted;
    for id in pkt.taint_table_ids {
        vm.taint_table.tainted_ids.insert(id);
    }
    for bits in pkt.taint_table_bits {
        vm.taint_table.tainted_bits.insert(bits);
    }
    {
        let mut qrs = vm.re_eval_trusted_qrs.borrow_mut();
        for entry in pkt.re_eval_trusted_qrs {
            qrs.insert(entry);
        }
    }
    vm.has_re_eval_trusted_qrs.set(pkt.has_re_eval_trusted_qrs);
    vm.format_ids = pkt.format_ids.into_iter().collect();
    vm.elem_ref_cells = pkt.elem_ref_cells.into_iter().collect();
    vm.sub_proto_cache = pkt.sub_proto_cache.into_iter().collect();
    vm.re_debug = pkt.re_debug;
    vm.warnings_all_forced = pkt.warnings_all_forced;
    if pkt.capture_io {
        vm.capture_stdout = Some(Vec::new());
        vm.capture_stderr = Some(Vec::new());
    }
    for (gid, g) in pkt.utf8_flagged {
        vm.utf8_flagged.insert((gid, g));
    }
    for ((gid, g), attrs) in pkt.attr_registry {
        vm.attr_registry.insert((gid, g), attrs);
    }
    let internal_globs = vm.ext_state_mut::<HashSet<(u32, u32)>>(EXT_KEY_THREADS_INTERNAL_GLOBS);
    for (gid, g) in pkt.threads_internal_globs {
        internal_globs.insert((gid, g));
    }
    let proxy_caps = vm.ext_state_mut::<SharedProxyCapMap>(EXT_KEY_SHARED_PROXY_CAPS);
    for (k, v) in pkt.shared_proxy_caps {
        proxy_caps.insert(k, v);
    }
    *vm.ext_state_mut::<Option<VmThreadRuntime>>(EXT_KEY_THREAD_RUNTIME) =
        Some(VmThreadRuntime::for_child(
            pkt.thread_group_id,
            pkt.tid,
            pkt.shared_store,
            pkt.thread_group,
            pkt.user_prop_registry,
            pkt.builtin_prop_ranges,
        ));

    (
        vm,
        pkt.entry_code,
        pkt.entry_args,
        pkt.parent_dyn_intern_len,
        pkt.parent_subs_len,
    )
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
#[inline(never)]
fn serialize_ret_val(
    vm: &Vm,
    v: Value,
    visited: &mut HashMap<GcId, usize>,
    nodes: &mut Vec<RetNode>,
) -> RetVal {
    let Some(id) = v.as_heap() else {
        let tainted = vm.taint_mode != 0 && vm.is_tainted(v);
        return RetVal::Inline { val: v, tainted };
    };
    let idx = serialize_ret_gc_id(vm, id, visited, nodes);
    RetVal::Node(idx)
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
#[inline(never)]
fn serialize_ret_gc_id(
    vm: &Vm,
    id: GcId,
    visited: &mut HashMap<GcId, usize>,
    nodes: &mut Vec<RetNode>,
) -> usize {
    if let Some(&idx) = visited.get(&id) {
        return idx;
    }
    let idx = nodes.len();
    visited.insert(id, idx);
    nodes.push(RetNode::WeakRef { target: None });

    let blessed = vm
        .heap
        .blessed(id)
        .map(|s| vm.interner.resolve(s).to_owned());
    let node_tainted = vm.taint_mode != 0 && vm.is_tainted(Value::from_heap(id));
    let node = match vm.heap.slot(id) {
        Some(slot) => match &slot.obj {
            HeapObj::Str(s) => RetNode::Str {
                text: s.clone(),
                utf8: slot.header.is_utf8() || is_utf8_flagged(vm, Value::from_heap(id)),
                vstring: slot.header.is_vstring(),
                tainted: node_tainted || slot.header.is_tainted(),
                blessed,
            },
            HeapObj::BigInt(n) => RetNode::BigInt {
                val: n.get(),
                tainted: node_tainted || slot.header.is_tainted(),
                blessed,
            },
            HeapObj::ScalarCell(inner) => {
                let sid = shared_id_of_gc_id(vm, id);
                let iv = if sid.is_some() {
                    RetVal::Inline { val: Value::UNDEF, tainted: false }
                } else {
                    serialize_ret_val(vm, *inner, visited, nodes)
                };
                RetNode::ScalarCell {
                    inner: iv,
                    shared_id: sid,
                    tainted: node_tainted || slot.header.is_tainted(),
                    blessed,
                }
            }
            HeapObj::Array(elems) => {
                let sid = shared_id_of_gc_id(vm, id);
                let evs = if sid.is_some() {
                    Vec::new()
                } else {
                    elems
                        .iter()
                        .map(|&e| serialize_ret_val(vm, e, visited, nodes))
                        .collect()
                };
                RetNode::Array {
                    elems: evs,
                    shared_id: sid,
                    tainted: node_tainted || slot.header.is_tainted(),
                    blessed,
                }
            }
            HeapObj::Hash(m) => {
                let sid = shared_id_of_gc_id(vm, id);
                let ents = if sid.is_some() {
                    Vec::new()
                } else {
                    m.entries_vec()
                        .into_iter()
                        .map(|(k, v)| (k, serialize_ret_val(vm, v, visited, nodes)))
                        .collect()
                };
                RetNode::Hash {
                    entries: ents,
                    shared_id: sid,
                    tainted: node_tainted || slot.header.is_tainted(),
                    blessed,
                }
            }
            HeapObj::Ref(tid) => {
                let target = serialize_ret_gc_id(vm, *tid, visited, nodes);
                RetNode::Ref {
                    target,
                    tainted: node_tainted || slot.header.is_tainted(),
                    blessed,
                }
            }
            HeapObj::WeakRef(tid, gen) => {
                let target = if vm.heap.is_alive_gen(*tid, *gen) {
                    Some(serialize_ret_gc_id(vm, *tid, visited, nodes))
                } else {
                    None
                };
                RetNode::WeakRef { target }
            }
            HeapObj::Regex(re) => {
                let code_closures = vm
                    .heap
                    .qr_code_closures
                    .get(&id)
                    .map(|list| {
                        list.iter()
                            .map(|&(cid, is_post, is_cond)| {
                                (serialize_ret_gc_id(vm, cid, visited, nodes), is_post, is_cond)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                RetNode::Regex {
                    pattern: re.pattern.clone(),
                    flags: re.flags,
                    tainted: node_tainted || slot.header.is_tainted(),
                    blessed,
                    has_code_eval: re.has_code_eval(),
                    code_closures,
                    raw_code_blocks: re.raw_code_blocks().to_vec(),
                }
            }
            HeapObj::Glob(g) => RetNode::Glob {
                pkg_name: vm.interner.resolve(g.package).to_owned(),
                name: vm.interner.resolve(g.name).to_owned(),
            },
            HeapObj::Closure {
                func_id,
                upvalues,
                package,
            } => {
                let uvs = upvalues
                    .iter()
                    .map(|&uid| serialize_ret_gc_id(vm, uid, visited, nodes))
                    .collect();
                RetNode::Closure {
                    func_id: *func_id,
                    upvalues: uvs,
                    pkg_name: vm.interner.resolve(*package).to_owned(),
                    tainted: node_tainted || slot.header.is_tainted(),
                    blessed,
                }
            }
            _ => RetNode::Str {
                text: String::new(),
                utf8: false,
                vstring: false,
                tainted: node_tainted || slot.header.is_tainted(),
                blessed,
            },
        },
        None => RetNode::WeakRef { target: None },
    };
    nodes[idx] = node;
    idx
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
#[inline(never)]
fn build_return_packet(
    vm: &mut Vm,
    ret_vals: Vec<Value>,
    parent_dyn_intern_len: usize,
    parent_subs_len: usize,
) -> ThreadReturnPacket {
    let all_dyn = vm.interner.snapshot_dynamic_strings();
    let new_intern_strings = if all_dyn.len() > parent_dyn_intern_len {
        all_dyn[parent_dyn_intern_len..].to_vec()
    } else {
        Vec::new()
    };
    let new_subs = if vm.subs.len() > parent_subs_len {
        vm.subs[parent_subs_len..]
            .iter()
            .map(SnapCompiledSub::from_sub)
            .collect()
    } else {
        Vec::new()
    };
    let mut visited = HashMap::new();
    let mut nodes = Vec::new();
    let roots = ret_vals
        .iter()
        .map(|&v| serialize_ret_val(vm, v, &mut visited, &mut nodes))
        .collect();
    for v in ret_vals {
        vm.heap.release(v);
    }
    let captured_stdout = vm.capture_stdout.take().unwrap_or_default();
    let captured_stderr = vm.capture_stderr.take().unwrap_or_default();
    ThreadReturnPacket {
        parent_dyn_intern_len,
        parent_subs_len,
        new_intern_strings,
        new_subs,
        nodes,
        roots,
        captured_stdout,
        captured_stderr,
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
#[inline(never)]
fn remap_sym_in_sub(
    sub: &mut CompiledSub,
    sym_map: &HashMap<SymId, SymId>,
    parent_subs_len: u32,
    base_fid: u32,
) {
    let map_sym = |s: SymId| sym_map.get(&s).copied().unwrap_or(s);
    let map_fid = |fid: u32| {
        if (fid & 0x8000_0000) == 0 && fid >= parent_subs_len {
            base_fid + (fid - parent_subs_len)
        } else {
            fid
        }
    };
    sub.id = map_fid(sub.id);
    sub.name = map_sym(sub.name);
    sub.package = map_sym(sub.package);
    sub.file = map_sym(sub.file);
    sub.default_package = map_sym(sub.default_package);
    if let Some((ref mut s, _)) = sub.forward_method {
        *s = map_sym(*s);
    }
    for fid in &mut sub.sub_protos {
        *fid = map_fid(*fid);
    }
    for env in &mut sub.eval_envs {
        for desc in env {
            if let Some((ref mut p, ref mut n)) = desc.global_alias {
                *p = map_sym(*p);
                *n = map_sym(*n);
            }
        }
    }
    for lp in &mut sub.loop_table {
        lp.label = map_sym(lp.label);
    }
    for op in &mut sub.ops {
        match op {
            Op::LoadGlobal { pkg, name, .. }
            | Op::StoreGlobal { pkg, name, .. }
            | Op::GetGlobalContainer { pkg, name, .. }
            | Op::SaveLocalGlobal { pkg, name, .. } => {
                *pkg = map_sym(*pkg);
                *name = map_sym(*name);
            }
            Op::LoopCtlNonLocal { label, .. } => {
                *label = map_sym(*label);
            }
            Op::CallNamed { name, pkg, .. } => {
                *name = map_sym(*name);
                *pkg = map_sym(*pkg);
            }
            Op::CallMethod { method, .. } => {
                *method = map_sym(*method);
            }
            Op::UseModule { mod_sym, .. } => {
                *mod_sym = map_sym(*mod_sym);
            }
            Op::SetPackage { pkg } | Op::BlessConst { pkg, .. } => {
                *pkg = map_sym(*pkg);
            }
            _ => {}
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
#[inline(never)]
fn normalize_thread_pkg_name(name: &str) -> &str {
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
    if s.is_empty() {
        "main"
    } else {
        s
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
#[inline(never)]
fn graft_return_packet(vm: &mut Vm, pkt: ThreadReturnPacket) -> VmResult<Vec<Value>> {
    if let Some(ref mut out) = vm.capture_stdout {
        out.extend_from_slice(&pkt.captured_stdout);
    }
    if let Some(ref mut err) = vm.capture_stderr {
        err.extend_from_slice(&pkt.captured_stderr);
    }

    // Pre-validate every returned glob against parent locked/restricted stashes
    // before mutating parent heap or sub tables.
    for node in &pkt.nodes {
        if let RetNode::Glob { pkg_name, name } = node {
            let norm_pkg = normalize_thread_pkg_name(pkg_name);
            let psym = vm.intern_checked(norm_pkg)?;
            let nsym = vm.intern_checked(name)?;
            vm.check_stash_new_glob_allowed(psym, nsym)?;
        }
    }

    // Build SymId remap table for any strings newly interned in child.
    let mut sym_map: HashMap<SymId, SymId> = HashMap::new();
    if !pkt.new_intern_strings.is_empty() {
        let base_dyn = pkt.parent_dyn_intern_len;
        let builtin_len = Interner::new()
            .intern("__perlrs_builtin_len_probe__")
            .0 as usize;
        let child_base_id = builtin_len + base_dyn;
        for (i, s) in pkt.new_intern_strings.iter().enumerate() {
            let child_sym = SymId((child_base_id + i) as u32);
            let parent_sym = vm.interner.intern(s);
            if child_sym != parent_sym {
                sym_map.insert(child_sym, parent_sym);
            }
        }
    }

    let parent_subs_len = pkt.parent_subs_len as u32;
    let base_fid = vm.subs.len() as u32;
    for snap_sub in pkt.new_subs {
        let mut sub = snap_sub.into_sub();
        remap_sym_in_sub(&mut sub, &sym_map, parent_subs_len, base_fid);
        // Rebuild const_str_vals in parent's heap so pointers are valid in parent.
        sub.const_str_vals = sub
            .const_strs
            .iter()
            .map(|s| {
                let v = vm.heap.alloc_str_val(s);
                if v.is_heap() {
                    vm.heap.retain(v);
                }
                v
            })
            .collect();
        vm.subs.push(sub);
    }

    // Pass 1: allocate placeholder GcId for each node.
    let mut node_ids: Vec<GcId> = Vec::with_capacity(pkt.nodes.len());
    for node in &pkt.nodes {
        let id = match node {
            RetNode::Str {
                text,
                utf8,
                vstring,
                tainted,
                blessed,
            } => {
                let id = vm.heap.alloc(HeapObj::Str(text.clone()));
                if *utf8 {
                    vm.heap.set_utf8_flag(id, true);
                    mark_utf8_str_val(vm, Value::from_heap(id));
                }
                if *vstring {
                    vm.heap.set_vstring(id, true);
                }
                if *tainted {
                    vm.mark_tainted(Value::from_heap(id));
                }
                if let Some(ref b) = blessed {
                    let sym = vm.interner.intern(b);
                    vm.heap.set_blessed(id, Some(sym));
                }
                id
            }
            RetNode::BigInt {
                val,
                tainted,
                blessed,
            } => {
                let id = vm.heap.alloc(HeapObj::BigInt(crate::gc::PackedI128::new(*val)));
                if *tainted {
                    vm.mark_tainted(Value::from_heap(id));
                }
                if let Some(ref b) = blessed {
                    let sym = vm.interner.intern(b);
                    vm.heap.set_blessed(id, Some(sym));
                }
                id
            }
            RetNode::ScalarCell {
                shared_id,
                tainted,
                blessed,
                ..
            } => {
                let id = vm.heap.alloc_cell(Value::UNDEF);
                if *tainted {
                    vm.mark_tainted(Value::from_heap(id));
                }
                if let Some(ref b) = blessed {
                    let sym = vm.interner.intern(b);
                    vm.heap.set_blessed(id, Some(sym));
                }
                if let Some(sid) = shared_id {
                    bind_gc_id_to_shared_slot(vm, id, *sid);
                }
                id
            }
            RetNode::Array {
                shared_id,
                tainted,
                blessed,
                ..
            } => {
                let id = vm.heap.alloc(HeapObj::Array(Vec::new()));
                if *tainted {
                    vm.mark_tainted(Value::from_heap(id));
                }
                if let Some(ref b) = blessed {
                    let sym = vm.interner.intern(b);
                    vm.heap.set_blessed(id, Some(sym));
                }
                if let Some(sid) = shared_id {
                    bind_gc_id_to_shared_slot(vm, id, *sid);
                }
                id
            }
            RetNode::Hash {
                shared_id,
                tainted,
                blessed,
                ..
            } => {
                let id = vm.heap.alloc_hash_box();
                if *tainted {
                    vm.mark_tainted(Value::from_heap(id));
                }
                if let Some(ref b) = blessed {
                    let sym = vm.interner.intern(b);
                    vm.heap.set_blessed(id, Some(sym));
                }
                if let Some(sid) = shared_id {
                    bind_gc_id_to_shared_slot(vm, id, *sid);
                }
                id
            }
            RetNode::Ref {
                tainted,
                blessed,
                ..
            } => {
                let id = vm.heap.alloc(HeapObj::Ref(GcId(0)));
                if *tainted {
                    vm.mark_tainted(Value::from_heap(id));
                }
                if let Some(ref b) = blessed {
                    let sym = vm.interner.intern(b);
                    vm.heap.set_blessed(id, Some(sym));
                }
                id
            }
            RetNode::WeakRef { .. } => vm.heap.alloc(HeapObj::WeakRef(GcId(0), 0)),
            RetNode::Regex {
                pattern,
                flags,
                tainted,
                blessed,
                has_code_eval,
                raw_code_blocks,
                ..
            } => {
                let compiled = if *has_code_eval || crate::regex_vm::has_code_eval_sentinel(pattern) {
                    CompiledRegex::compile_with_eval_opts(pattern, *flags, true, true).map(|mut rx| {
                        if rx.raw_code_blocks().is_empty() && !raw_code_blocks.is_empty() {
                            rx.set_raw_code_blocks(raw_code_blocks.clone());
                        }
                        rx
                    })
                } else {
                    CompiledRegex::compile(pattern, *flags)
                }
                .or_else(|_| CompiledRegex::compile("", RegexFlags::default()));
                let id = match compiled {
                    Ok(rx) => vm.heap.alloc(HeapObj::Regex(Rc::new(rx))),
                    Err(_) => vm.heap.alloc(HeapObj::Str(pattern.clone())),
                };
                if *tainted {
                    vm.mark_tainted(Value::from_heap(id));
                }
                if let Some(ref b) = blessed {
                    let sym = vm.interner.intern(b);
                    vm.heap.set_blessed(id, Some(sym));
                }
                id
            }
            RetNode::Glob { pkg_name, name } => {
                let norm_pkg = normalize_thread_pkg_name(pkg_name);
                let psym = vm.interner.intern(norm_pkg);
                let nsym = vm.interner.intern(name);
                let gid = vm.get_or_create_glob(psym, nsym);
                vm.heap.retain_id(gid);
                gid
            }
            RetNode::Closure {
                func_id,
                pkg_name,
                tainted,
                blessed,
                ..
            } => {
                let mapped_fid = if (*func_id & 0x8000_0000) == 0 && *func_id >= parent_subs_len {
                    base_fid + (*func_id - parent_subs_len)
                } else {
                    *func_id
                };
                let psym = vm.interner.intern(pkg_name);
                let id = vm.heap.alloc(HeapObj::Closure {
                    func_id: mapped_fid,
                    upvalues: crate::gc::CompactGcIds::empty(),
                    package: psym,
                });
                if *tainted {
                    vm.mark_tainted(Value::from_heap(id));
                }
                if let Some(ref b) = blessed {
                    let sym = vm.interner.intern(b);
                    vm.heap.set_blessed(id, Some(sym));
                }
                id
            }
        };
        node_ids.push(id);
    }

    // Pass 2: wire internal edges with proper retains.
    let resolve_rv = |vm: &mut Vm, rv: &RetVal, ids: &[GcId]| -> Value {
        match rv {
            RetVal::Inline { val, tainted } => {
                if *tainted && vm.taint_mode != 0 {
                    vm.taint_value(*val)
                } else {
                    *val
                }
            }
            RetVal::Node(idx) => {
                let id = ids[*idx];
                vm.heap.retain_id(id);
                Value::from_heap(id)
            }
        }
    };

    for (idx, node) in pkt.nodes.iter().enumerate() {
        let id = node_ids[idx];
        match node {
            RetNode::ScalarCell {
                inner, shared_id, ..
            } if shared_id.is_none() => {
                let val = resolve_rv(vm, inner, &node_ids);
                vm.heap.cell_set(id, val);
                vm.heap.release(val);
            }
            RetNode::Array {
                elems, shared_id, ..
            } if shared_id.is_none() => {
                let vals: Vec<Value> = elems
                    .iter()
                    .map(|rv| resolve_rv(vm, rv, &node_ids))
                    .collect();
                if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(id) {
                    *arr = vals;
                } else {
                    for v in vals {
                        vm.heap.release(v);
                    }
                }
            }
            RetNode::Hash {
                entries, shared_id, ..
            } if shared_id.is_none() => {
                let mut map = PerlHash::with_capacity(entries.len());
                for (k, rv) in entries {
                    let v = resolve_rv(vm, rv, &node_ids);
                    map.insert(k.clone(), v);
                }
                if let Some(HeapObj::Hash(h)) = vm.heap.get_mut(id) {
                    **h = map;
                } else {
                    for v in map.into_values_vec() {
                        vm.heap.release(v);
                    }
                }
            }
            RetNode::Ref { target, .. } => {
                let tid = node_ids[*target];
                vm.heap.retain_id(tid);
                if let Some(HeapObj::Ref(ref mut t)) = vm.heap.get_mut(id) {
                    *t = tid;
                } else {
                    vm.heap.release_id(tid);
                }
            }
            RetNode::WeakRef { target } => {
                if let Some(tidx) = target {
                    let tid = node_ids[*tidx];
                    let tgen = vm.heap.slot_gen(tid);
                    if let Some(HeapObj::WeakRef(ref mut t, ref mut g)) = vm.heap.get_mut(id) {
                        *t = tid;
                        *g = tgen;
                    }
                }
            }
            RetNode::Regex { code_closures, .. } if !code_closures.is_empty() => {
                let mut cls = Vec::with_capacity(code_closures.len());
                for &(cidx, is_post, is_cond) in code_closures {
                    let cid = node_ids[cidx];
                    vm.heap.retain_id(cid);
                    cls.push((cid, is_post, is_cond));
                }
                vm.heap.qr_code_closures.insert(id, cls);
            }
            RetNode::Closure { upvalues, .. } => {
                let mut uvs = Vec::with_capacity(upvalues.len());
                for &uidx in upvalues {
                    let uid = node_ids[uidx];
                    vm.heap.retain_id(uid);
                    uvs.push(uid);
                }
                if let Some(HeapObj::Closure {
                    upvalues: ref mut dst_uvs,
                    ..
                }) = vm.heap.get_mut(id)
                {
                    *dst_uvs = crate::gc::CompactGcIds::from_vec(uvs);
                } else {
                    for u in uvs {
                        vm.heap.release_id(u);
                    }
                }
            }
            _ => {}
        }
    }

    // Build owned return values for roots, then release Pass 1's initial ref on every node.
    let roots: Vec<Value> = pkt
        .roots
        .iter()
        .map(|rv| resolve_rv(vm, rv, &node_ids))
        .collect();
    for id in node_ids {
        vm.heap.release_id(id);
    }
    Ok(roots)
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
#[inline(never)]
fn invoke_clone_methods(vm: &mut Vm) {
    let clone_sym = vm.interner.intern("CLONE");
    let mut pkgs: Vec<SymId> = Vec::new();
    let mut seen: HashSet<SymId> = HashSet::new();
    for (&(pkg, name), &gid) in &vm.stashes {
        if name != clone_sym || !seen.insert(pkg) {
            continue;
        }
        let pname = vm.interner.resolve(pkg);
        if pname == "threads" || pname.starts_with("threads::") {
            continue;
        }
        if let Some(HeapObj::Glob(g)) = vm.heap.get(gid) {
            if g.code.is_some() {
                pkgs.push(pkg);
            }
        }
    }
    for pkg in pkgs {
        let pkg_name = vm.interner.resolve(pkg).to_owned();
        let pkg_val = vm.heap.alloc_str(pkg_name);
        if let Ok(rv) = vm.call_named_sub(pkg, clone_sym, vec![pkg_val], Context::Void) {
            vm.heap.release(rv);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
#[inline(never)]
fn run_child_os_thread(pkt: ThreadClonePacket, state: Arc<OsThreadState>) -> ThreadOutcome {
    let tid = pkt.tid;
    let ctx = pkt.ctx;
    let (mut vm, entry_code, entry_args, parent_dyn_len, parent_subs_len) =
        restore_vm_from_clone_packet(pkt);

    invoke_clone_methods(&mut vm);

    let outcome = match entry_code {
        None => {
            let err = "Not a CODE reference\n".to_owned();
            let _ = vm.emit_runtime_warning(format!(
                "Thread {} terminated abnormally: {}",
                tid, err
            ));
            *state.error.lock().unwrap_or_else(|e| e.into_inner()) = Some(err.clone());
            vm.heap.flush_all_io();
            let captured_stdout = vm.capture_stdout.take().unwrap_or_default();
            let captured_stderr = vm.capture_stderr.take().unwrap_or_default();
            ThreadOutcome::Died {
                err,
                captured_stdout,
                captured_stderr,
            }
        }
        Some(code) => {
            let vm_ctx = ctx.to_vm_context();
            vm.list_buf.clear();
            vm.list_written = false;
            let call_res = vm.call_value(code, entry_args, vm_ctx);
            vm.heap.release(code);
            match call_res {
                Ok(rv) => {
                    let ret_vals = match ctx {
                        ThreadCtx::List => {
                            // `call_value(..., Context::List)` always populates `vm.list_buf`
                            // with the exact returned list (including empty `return ()`).
                            vm.heap.release(rv);
                            std::mem::take(&mut vm.list_buf)
                        }
                        ThreadCtx::Scalar => {
                            for v in vm.list_buf.drain(..) {
                                vm.heap.release(v);
                            }
                            vec![rv]
                        }
                        ThreadCtx::Void => {
                            vm.heap.release(rv);
                            for v in vm.list_buf.drain(..) {
                                vm.heap.release(v);
                            }
                            vec![Value::UNDEF]
                        }
                    };
                    vm.heap.flush_all_io();
                    let ret_pkt =
                        build_return_packet(&mut vm, ret_vals, parent_dyn_len, parent_subs_len);
                    ThreadOutcome::Returned(ret_pkt)
                }
                Err(e) => {
                    for v in vm.list_buf.drain(..) {
                        vm.heap.release(v);
                    }
                    vm.heap.flush_all_io();
                    if e.starts_with("__THREADS_EXIT__") || e.starts_with("\x00EXIT:") {
                        let captured_stdout = vm.capture_stdout.take().unwrap_or_default();
                        let captured_stderr = vm.capture_stderr.take().unwrap_or_default();
                        ThreadOutcome::ExitedCleanly {
                            captured_stdout,
                            captured_stderr,
                        }
                    } else {
                        let _ = vm.emit_runtime_warning(format!(
                            "Thread {} terminated abnormally: {}",
                            tid, e
                        ));
                        *state.error.lock().unwrap_or_else(|e2| e2.into_inner()) = Some(e.clone());
                        let captured_stdout = vm.capture_stdout.take().unwrap_or_default();
                        let captured_stderr = vm.capture_stderr.take().unwrap_or_default();
                        ThreadOutcome::Died {
                            err: e,
                            captured_stdout,
                            captured_stderr,
                        }
                    }
                }
            }
        }
    };

    drain_thread_held_shared_locks(&mut vm);
    // Avoid running parent's END/DESTROY hooks twice on dropped child heap clones.
    vm.skip_exit_gc = true;
    drop(vm);
    outcome
}

#[cold]
#[inline(never)]
fn threads_use_os_threads_native(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Ok(Value::ONE)
    }
    #[cfg(target_arch = "wasm32")]
    {
        Ok(Value::ZERO)
    }
}

#[cold]
#[inline(never)]
fn threads_current_tid_native(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(not(target_arch = "wasm32"))]
    let tid = vm_thread_runtime(vm).current_os_tid;
    #[cfg(target_arch = "wasm32")]
    let tid = vm
        .ext_state::<Vec<i64>>(EXT_KEY_THREAD_TID_STACK)
        .and_then(|s| s.last().copied())
        .unwrap_or(0);
    Ok(Value::from_i48_unchecked(tid))
}

#[cold]
#[inline(never)]
fn threads_yield_native(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = vm;
        std::thread::yield_now();
    }
    #[cfg(target_arch = "wasm32")]
    {
        threads_wasm_drain_pending(vm)?;
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn threads_os_is_running_native(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let tid = args.first().copied().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
        if tid == 0 {
            return Ok(Value::ONE);
        }
        let group = vm_thread_group(vm);
        let map = group.threads.read().unwrap_or_else(|e| e.into_inner());
        let running = map
            .get(&tid)
            .is_some_and(|st| !st.finished.load(Ordering::Acquire));
        Ok(if running { Value::ONE } else { Value::ZERO })
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (vm, args);
        Ok(Value::ZERO)
    }
}

#[cold]
#[inline(never)]
fn threads_os_is_joinable_native(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let tid = args.first().copied().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
        let group = vm_thread_group(vm);
        let map = group.threads.read().unwrap_or_else(|e| e.into_inner());
        let joinable = map.get(&tid).is_some_and(|st| {
            st.finished.load(Ordering::Acquire)
                && !st.detached.load(Ordering::Acquire)
                && !st.joined.load(Ordering::Acquire)
        });
        Ok(if joinable { Value::ONE } else { Value::ZERO })
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (vm, args);
        Ok(Value::ZERO)
    }
}

#[cold]
#[inline(never)]
fn threads_os_is_detached_native(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let tid = args.first().copied().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
        let group = vm_thread_group(vm);
        let map = group.threads.read().unwrap_or_else(|e| e.into_inner());
        let detached = map
            .get(&tid)
            .is_some_and(|st| st.detached.load(Ordering::Acquire));
        Ok(if detached { Value::ONE } else { Value::ZERO })
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (vm, args);
        Ok(Value::ZERO)
    }
}

#[cold]
#[inline(never)]
fn threads_os_error_native(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let tid = args.first().copied().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
        let group = vm_thread_group(vm);
        let map = group.threads.read().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = map.get(&tid) {
            if let Some(ref err) = *st.error.lock().unwrap_or_else(|e| e.into_inner()) {
                return Ok(vm.heap.alloc_str(err.clone()));
            }
        }
        Ok(Value::UNDEF)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (vm, args);
        Ok(Value::UNDEF)
    }
}

#[cold]
#[inline(never)]
fn threads_os_ctx_native(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let tid = args.first().copied().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
        let group = vm_thread_group(vm);
        let map = group.threads.read().unwrap_or_else(|e| e.into_inner());
        let s = map
            .get(&tid)
            .map(|st| st.ctx.as_str())
            .unwrap_or("scalar");
        Ok(vm.heap.alloc_str_val(s))
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = args;
        Ok(vm.heap.alloc_str_val("scalar"))
    }
}

#[cold]
#[inline(never)]
fn threads_os_list_tids_native(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let which = args.first().copied().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
        let group = vm_thread_group(vm);
        let map = group.threads.read().unwrap_or_else(|e| e.into_inner());
        let mut tids: Vec<i64> = map
            .values()
            .filter(|st| {
                if st.detached.load(Ordering::Acquire) || st.joined.load(Ordering::Acquire) {
                    return false;
                }
                let fin = st.finished.load(Ordering::Acquire);
                match which {
                    1 => !fin,
                    2 => fin,
                    _ => true,
                }
            })
            .map(|st| st.tid)
            .collect();
        tids.sort_unstable();
        let n = tids.len() as i64;
        if ctx == Context::List {
            vm.list_buf.clear();
            for tid in tids {
                vm.list_buf.push(Value::from_i48_unchecked(tid));
            }
            vm.list_written = true;
        }
        Ok(Value::from_i48_unchecked(n))
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (vm, args, ctx);
        Ok(Value::ZERO)
    }
}

#[cfg(target_arch = "wasm32")]
#[cold]
#[inline(never)]
fn wasm_thread_hash_check_write(vm: &Vm, hid: GcId, key: &str) -> VmResult<()> {
    if vm.is_readonly(hid)
        || vm.is_named_capture_hash(hid)
        || vm.stash_hashes.contains_key(&hid)
        || vm.tied_hashes.get_live(hid, &vm.heap).is_some()
    {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    vm.check_hash_write_allowed(hid, key)
}

#[cfg(target_arch = "wasm32")]
#[cold]
#[inline(never)]
fn wasm_thread_hash_check_delete(vm: &Vm, hid: GcId, key: &str) -> VmResult<()> {
    if vm.is_readonly(hid)
        || vm.is_named_capture_hash(hid)
        || vm.stash_hashes.contains_key(&hid)
        || vm.tied_hashes.get_live(hid, &vm.heap).is_some()
    {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    vm.check_hash_delete_allowed(hid, key)
}

#[cfg(target_arch = "wasm32")]
#[cold]
#[inline(never)]
fn threads_wasm_run_self(vm: &mut Vm, self_val: Value, resumed: bool) -> VmResult<()> {
    let Some(hid) = self_val.as_ref_target(&vm.heap) else {
        return Ok(());
    };
    let hgen = vm.heap.gen_of(hid);
    let is_genuine_thread = vm
        .ext_state::<HashSet<(GcId, u32)>>(EXT_KEY_WASM_THREAD_HIDS)
        .is_some_and(|s| s.contains(&(hid, hgen)));
    if !is_genuine_thread {
        return Ok(());
    }
    let (pending, has_code, has_args, has_saved_curr) = match vm.heap.get(hid) {
        Some(HeapObj::Hash(m)) => (
            m.get_str("pending").is_some_and(|v| v.is_truthy(&vm.heap)),
            m.contains_key("code"),
            m.contains_key("args"),
            m.contains_key("saved_curr"),
        ),
        _ => (false, false, false, false),
    };
    if !pending {
        return Ok(());
    }
    wasm_thread_hash_check_write(vm, hid, "pending")?;
    if has_code {
        wasm_thread_hash_check_delete(vm, hid, "code")?;
    }
    if has_args {
        wasm_thread_hash_check_delete(vm, hid, "args")?;
    }
    if has_saved_curr {
        wasm_thread_hash_check_delete(vm, hid, "saved_curr")?;
    }
    let (tid, ctx_str) = match vm.heap.get(hid) {
        Some(HeapObj::Hash(m)) => {
            let t = m.get_str("tid").map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
            let c = m
                .get_str("ctx")
                .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
                .unwrap_or_else(|| String::from("scalar"));
            (t, c)
        }
        _ => (0, String::from("scalar")),
    };
    let (old_pend, code_val, args_ref, saved_curr) = {
        let mut old_pend = None;
        let mut code_val = Value::UNDEF;
        let mut args_ref = Value::UNDEF;
        let mut saved_curr = Value::UNDEF;
        if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
            old_pend = m.insert("pending".to_owned(), Value::ZERO);
            if let Some(c) = m.remove("code") {
                code_val = c;
            }
            if let Some(a) = m.remove("args") {
                args_ref = a;
            }
            if let Some(sc) = m.remove("saved_curr") {
                saved_curr = sc;
            }
        }
        (old_pend, code_val, args_ref, saved_curr)
    };
    if let Some(old) = old_pend {
        vm.heap.release(old);
    }
    let mut call_args: Vec<Value> = Vec::new();
    if let Some(aid) = args_ref.as_ref_target(&vm.heap) {
        if let Some(HeapObj::Array(elems)) = vm.heap.get(aid) {
            call_args = elems.clone();
            for &v in &call_args {
                vm.heap.retain(v);
            }
        }
    }
    let prev_in_res = *vm.ext_state_mut::<bool>(EXT_KEY_WASM_IN_RESUMED);
    *vm.ext_state_mut::<bool>(EXT_KEY_WASM_IN_RESUMED) = resumed;

    threads_snapshot_state_internal(vm, Some(code_val), Some(self_val), Some(args_ref), tid);

    let mut err_opt: Option<String> = None;
    let mut res_vals: Vec<Value> = Vec::new();
    if !code_val.is_defined(&vm.heap) {
        err_opt = Some("Not a CODE reference\n".to_owned());
    } else {
        let call_ctx = match ctx_str.as_str() {
            "list" => Context::List,
            "scalar" => Context::Scalar,
            _ => Context::Void,
        };
        vm.list_buf.clear();
        vm.list_written = false;
        match vm.call_value(code_val, call_args, call_ctx) {
            Ok(rv) => match call_ctx {
                Context::List => {
                    if vm.list_written {
                        res_vals = std::mem::take(&mut vm.list_buf);
                        vm.heap.release(rv);
                    } else {
                        res_vals.push(rv);
                    }
                }
                Context::Scalar => res_vals.push(rv),
                Context::Void => {
                    vm.heap.release(rv);
                    res_vals.push(Value::UNDEF);
                }
            },
            Err(e) => {
                err_opt = Some(e);
            }
        }
    }

    threads_restore_state_internal(vm);
    *vm.ext_state_mut::<bool>(EXT_KEY_WASM_IN_RESUMED) = prev_in_res;
    if saved_curr.is_defined(&vm.heap) {
        let ct_sym = vm.interner.intern("curr_test");
        if let Some(ct_sub) = vm.find_sub_in_pkg(SymId::MAIN, ct_sym) {
            vm.heap.retain(ct_sub);
            vm.heap.retain(saved_curr);
            let _ = vm.call_value(ct_sub, vec![saved_curr], Context::Void);
            vm.heap.release(ct_sub);
        }
    }

    let res_ref = vm.heap.alloc_array_ref(res_vals);
    if let Err(e) = wasm_thread_hash_check_write(vm, hid, "res") {
        vm.heap.release(res_ref);
        vm.heap.release(code_val);
        vm.heap.release(args_ref);
        vm.heap.release(saved_curr);
        return Err(e);
    }
    let old_res = match vm.heap.get_mut(hid) {
        Some(HeapObj::Hash(m)) => m.insert("res".to_owned(), res_ref),
        _ => Some(res_ref),
    };
    if let Some(old) = old_res {
        vm.heap.release(old);
    }

    if let Some(err) = err_opt {
        if err.starts_with("__THREADS_DEFER__") {
            for k in ["code", "args", "saved_curr", "pending", "state"] {
                if let Err(e) = wasm_thread_hash_check_write(vm, hid, k) {
                    vm.heap.release(code_val);
                    vm.heap.release(args_ref);
                    vm.heap.release(saved_curr);
                    return Err(e);
                }
            }
            let st_v = vm.heap.alloc_str_val("running");
            let mut to_release: Vec<Value> = Vec::new();
            if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                if let Some(old) = m.insert("code".to_owned(), code_val) {
                    to_release.push(old);
                }
                if let Some(old) = m.insert("args".to_owned(), args_ref) {
                    to_release.push(old);
                }
                if let Some(old) = m.insert("saved_curr".to_owned(), saved_curr) {
                    to_release.push(old);
                }
                if let Some(old) = m.insert("pending".to_owned(), Value::ONE) {
                    to_release.push(old);
                }
                if let Some(old) = m.insert("state".to_owned(), st_v) {
                    to_release.push(old);
                }
            } else {
                to_release.push(code_val);
                to_release.push(args_ref);
                to_release.push(saved_curr);
                to_release.push(st_v);
            }
            for old in to_release {
                vm.heap.release(old);
            }
            vm.heap.retain(self_val);
            vm.ext_state_mut::<Vec<Value>>(EXT_KEY_WASM_PENDING)
                .push(self_val);
            return Ok(());
        } else if err.starts_with("__THREADS_EXIT__") {
            if let Err(e) = wasm_thread_hash_check_write(vm, hid, "err") {
                vm.heap.release(code_val);
                vm.heap.release(args_ref);
                vm.heap.release(saved_curr);
                return Err(e);
            }
            let old_err = match vm.heap.get_mut(hid) {
                Some(HeapObj::Hash(m)) => m.insert("err".to_owned(), Value::UNDEF),
                _ => None,
            };
            if let Some(old) = old_err {
                vm.heap.release(old);
            }
        } else {
            if let Err(e) = wasm_thread_hash_check_write(vm, hid, "err") {
                vm.heap.release(code_val);
                vm.heap.release(args_ref);
                vm.heap.release(saved_curr);
                return Err(e);
            }
            let ev = vm.heap.alloc_str(err.clone());
            let old_err = match vm.heap.get_mut(hid) {
                Some(HeapObj::Hash(m)) => m.insert("err".to_owned(), ev),
                _ => Some(ev),
            };
            if let Some(old) = old_err {
                vm.heap.release(old);
            }
            let _ = vm.emit_runtime_warning(format!("Thread {} terminated abnormally: {}", tid, err));
        }
    }
    vm.heap.release(code_val);
    vm.heap.release(args_ref);
    vm.heap.release(saved_curr);
    wasm_thread_hash_check_write(vm, hid, "state")?;
    let jv = vm.heap.alloc_str_val("joinable");
    let old_st = match vm.heap.get_mut(hid) {
        Some(HeapObj::Hash(m)) => m.insert("state".to_owned(), jv),
        _ => Some(jv),
    };
    if let Some(old) = old_st {
        vm.heap.release(old);
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
#[cold]
#[inline(never)]
fn threads_wasm_drain_pending(vm: &mut Vm) -> VmResult<()> {
    if *vm.ext_state_mut::<bool>(EXT_KEY_WASM_DRAINING) {
        return Ok(());
    }
    *vm.ext_state_mut::<bool>(EXT_KEY_WASM_DRAINING) = true;
    let batch: Vec<Value> =
        std::mem::take(vm.ext_state_mut::<Vec<Value>>(EXT_KEY_WASM_PENDING));
    let mut res = Ok(());
    for t in batch {
        if res.is_ok() {
            res = threads_wasm_run_self(vm, t, true);
        }
        vm.heap.release(t);
    }
    *vm.ext_state_mut::<bool>(EXT_KEY_WASM_DRAINING) = false;
    res
}

#[cfg(target_arch = "wasm32")]
#[cold]
#[inline(never)]
fn threads_call_impl_wasm(
    vm: &mut Vm,
    impl_name: &str,
    mut args: Vec<Value>,
    ctx: Context,
    set_caller_pkg: bool,
) -> VmResult<Value> {
    if matches!(impl_name, "_join_impl" | "_detach_impl") {
        if let Some(&self_val) = args.first() {
            threads_wasm_run_self(vm, self_val, true)?;
        }
    }
    let thr_pkg = vm.interner.intern("threads");
    let impl_sym = vm.interner.intern(impl_name);
    let Some(callee) = vm.find_sub_in_pkg(thr_pkg, impl_sym) else {
        return Ok(Value::UNDEF);
    };
    for &a in &args {
        vm.heap.retain(a);
    }
    if set_caller_pkg {
        let caller_str = vm.interner.resolve(vm.current_package()).to_owned();
        let val = vm.heap.alloc_str(format!("\x00CALLER:{caller_str}"));
        args.insert(0, val);
    }
    vm.heap.retain(callee);
    let res = vm.call_value(callee, args, ctx);
    vm.heap.release(callee);
    if impl_name == "_create_impl" {
        if let Ok(self_val) = res {
            if let Some(hid) = self_val.as_ref_target(&vm.heap) {
                let hgen = vm.heap.gen_of(hid);
                vm.ext_state_mut::<HashSet<(GcId, u32)>>(EXT_KEY_WASM_THREAD_HIDS)
                    .insert((hid, hgen));
            }
            if let Err(e) = threads_wasm_run_self(vm, self_val, false) {
                vm.heap.release(self_val);
                return Err(e);
            }
        }
    }
    if res.is_ok() && ctx == Context::List && impl_name == "_join_impl" {
        vm.list_written = true;
    }
    res
}

#[cfg(not(target_arch = "wasm32"))]
#[cold]
#[inline(never)]
fn extract_thread_tid_from_obj(vm: &Vm, self_val: Value) -> Option<i64> {
    let hid = self_val.as_ref_target(&vm.heap)?;
    match vm.heap.get(hid) {
        Some(HeapObj::Hash(m)) => m.get_str("tid").map(|v| v.to_i64(&vm.heap)),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn threads_create_native(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    #[cfg(target_arch = "wasm32")]
    {
        return threads_call_impl_wasm(vm, "_create_impl", args, ctx, true);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut idx = 0usize;
        let class_name = if let Some(&cval) = args.get(idx) {
            idx += 1;
            if let Some(tid) = cval.as_ref_target(&vm.heap) {
                vm.heap
                    .blessed(tid)
                    .map(|s| vm.interner.resolve(s).to_owned())
                    .unwrap_or_else(|| "threads".to_owned())
            } else {
                let s = cval.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if s.is_empty() { "threads".to_owned() } else { s }
            }
        } else {
            "threads".to_owned()
        };

        let thr_pkg = vm.interner.intern("threads");
        let def_stack_sym = vm.interner.intern("DEFAULT_STACK");
        let default_stack = vm
            .get_global_scalar(thr_pkg, def_stack_sym)
            .to_i64(&vm.heap)
            .max(0) as usize;
        let exit_mode_sym = vm.interner.intern("EXIT_MODE");
        let default_exit_mode = {
            let v = vm.get_global_scalar(thr_pkg, exit_mode_sym);
            if v.is_defined(&vm.heap) {
                v.to_perl_string(&vm.heap, &vm.interner).into_owned()
            } else {
                "normal".to_owned()
            }
        };

        let mut opt_ctx: Option<ThreadCtx> = None;
        let mut user_stack = default_stack;
        let mut exit_mode = default_exit_mode;

        if let Some(&maybe_opts) = args.get(idx) {
            if let Some(hid) = maybe_opts.as_ref_target(&vm.heap) {
                if vm.heap.blessed(hid).is_none() {
                    if let Some(HeapObj::Hash(m)) = vm.heap.get(hid) {
                        idx += 1;
                        if let Some(cv) = m.get_str("context") {
                            if cv.is_defined(&vm.heap) {
                                match cv.to_perl_string(&vm.heap, &vm.interner).as_ref() {
                                    "list" => opt_ctx = Some(ThreadCtx::List),
                                    "scalar" => opt_ctx = Some(ThreadCtx::Scalar),
                                    "void" => opt_ctx = Some(ThreadCtx::Void),
                                    _ => {}
                                }
                            }
                        } else if m.get_str("list").is_some_and(|v| v.is_truthy(&vm.heap)) {
                            opt_ctx = Some(ThreadCtx::List);
                        } else if m.get_str("scalar").is_some_and(|v| v.is_truthy(&vm.heap)) {
                            opt_ctx = Some(ThreadCtx::Scalar);
                        } else if m.get_str("void").is_some_and(|v| v.is_truthy(&vm.heap)) {
                            opt_ctx = Some(ThreadCtx::Void);
                        }
                        if let Some(sv) = m.get_str("stack_size").or_else(|| m.get_str("stack")) {
                            if sv.is_defined(&vm.heap) {
                                user_stack = sv.to_i64(&vm.heap).max(0) as usize;
                            }
                        }
                        if let Some(ev) = m.get_str("exit") {
                            if ev.is_defined(&vm.heap) {
                                exit_mode = ev.to_perl_string(&vm.heap, &vm.interner).into_owned();
                            }
                        }
                    }
                }
            }
        }

        let thread_ctx = opt_ctx.unwrap_or(match ctx {
            Context::List => ThreadCtx::List,
            Context::Scalar => ThreadCtx::Scalar,
            Context::Void => ThreadCtx::Void,
        });

        let entry_val = args.get(idx).copied();
        if entry_val.is_some() {
            idx += 1;
        }
        let entry_args: Vec<Value> = if idx < args.len() {
            args[idx..].to_vec()
        } else {
            Vec::new()
        };

        // Resolve CODE ref or named subroutine in caller package.
        let entry_code: Option<Value> = match entry_val {
            Some(ev) => {
                if let Some(id) = ev.as_heap() {
                    match vm.heap.get(id) {
                        Some(HeapObj::Closure { .. }) => Some(ev),
                        Some(HeapObj::Ref(tid))
                            if matches!(vm.heap.get(*tid), Some(HeapObj::Closure { .. })) =>
                        {
                            Some(Value::from_heap(*tid))
                        }
                        _ => None,
                    }
                } else if ev.is_defined(&vm.heap) {
                    let s = ev.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    if s.is_empty() {
                        None
                    } else {
                        let caller_pkg = vm.current_package();
                        let (pkg_sym, sub_sym) = if let Some((p, n)) = s.rsplit_once("::") {
                            let ps = if p.is_empty() { "main" } else { p };
                            (vm.interner.intern(ps), vm.interner.intern(n))
                        } else {
                            (caller_pkg, vm.interner.intern(&s))
                        };
                        vm.find_sub_in_pkg(pkg_sym, sub_sym)
                    }
                } else {
                    None
                }
            }
            None => None,
        };

        let group = vm_thread_group(vm);
        let active_threads = {
            let map = group.threads.read().unwrap_or_else(|e| e.into_inner());
            map.values()
                .filter(|st| !st.finished.load(Ordering::Acquire))
                .count()
        };
        if active_threads >= vm.budget.max_threads {
            let _ = vm.emit_runtime_warning(format!(
                "Thread creation failed: thread limit ({}) exceeded\n",
                vm.budget.max_threads
            ));
            return Ok(Value::UNDEF);
        }
        let tid = group.next_tid.fetch_add(1, Ordering::Relaxed);

        // Flush parent stdio before spawning so child never duplicates buffered parent output.
        vm.heap.flush_all_io();

        let pkt = snapshot_vm_for_thread(vm, entry_code, entry_args, tid, thread_ctx);

        let state = Arc::new(OsThreadState {
            tid,
            ctx: thread_ctx,
            detached: AtomicBool::new(false),
            joined: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            error: Mutex::new(None),
            outcome: Mutex::new(None),
            join_handle: Mutex::new(None),
        });
        group
            .threads
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(tid, Arc::clone(&state));

        let state_child = Arc::clone(&state);
        let thr_name = format!("perlrs-thr-{}", tid);
        match vm.sysops.spawn_thread(
            &thr_name,
            Box::new(move || {
                let out = run_child_os_thread(pkt, Arc::clone(&state_child));
                *state_child.outcome.lock().unwrap_or_else(|e| e.into_inner()) = Some(out);
                state_child.finished.store(true, Ordering::Release);
            }),
        ) {
            Ok(handle) => {
                *state.join_handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
            }
            Err(e) => {
                group
                    .threads
                    .write()
                    .unwrap_or_else(|e2| e2.into_inner())
                    .remove(&tid);
                let _ = vm.emit_runtime_warning(format!(
                    "Thread creation failed: {}\n",
                    e
                ));
                return Ok(Value::UNDEF);
            }
        }

        // Build blessed `threads` handle object for parent.
        let mut h = PerlHash::new();
        h.insert("tid".to_owned(), Value::from_i48_unchecked(tid));
        h.insert("state".to_owned(), vm.heap.alloc_str_val("running"));
        h.insert("ctx".to_owned(), vm.heap.alloc_str_val(thread_ctx.as_str()));
        let empty_res = vm.heap.alloc(HeapObj::Array(Vec::new()));
        let empty_res_ref = vm.heap.alloc_ref(empty_res);
        vm.heap.release_id(empty_res);
        h.insert("res".to_owned(), empty_res_ref);
        h.insert("err".to_owned(), Value::UNDEF);
        h.insert(
            "stack".to_owned(),
            Value::from_i48_unchecked(user_stack as i64),
        );
        h.insert("exit".to_owned(), vm.heap.alloc_str(exit_mode));
        h.insert("detached".to_owned(), Value::ZERO);
        h.insert("joined".to_owned(), Value::ZERO);
        let hid = vm.heap.alloc_hash_from(h);
        let cls_sym = vm.interner.intern(&class_name);
        vm.heap.set_blessed(hid, Some(cls_sym));
        let self_ref = vm.heap.alloc_ref(hid);
        vm.heap.release_id(hid);

        Ok(self_ref)
    }
}

#[cold]
#[inline(never)]
fn threads_join_native(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    #[cfg(target_arch = "wasm32")]
    {
        return threads_call_impl_wasm(vm, "_join_impl", args, ctx, false);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let Some(&self_val) = args.first() else {
            return Err("Thread already joined\n".to_owned());
        };
        let Some(tid) = extract_thread_tid_from_obj(vm, self_val) else {
            return Err("Thread already joined\n".to_owned());
        };
        let group = vm_thread_group(vm);
        let state = {
            let map = group.threads.read().unwrap_or_else(|e| e.into_inner());
            map.get(&tid).cloned()
        };
        let Some(state) = state else {
            return Err("Thread already joined\n".to_owned());
        };
        if state.detached.load(Ordering::Acquire) {
            return Err("Cannot join a detached thread\n".to_owned());
        }
        if state.joined.swap(true, Ordering::AcqRel) {
            return Err("Thread already joined\n".to_owned());
        }

        let handle = state
            .join_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let outcome = match handle {
            Some(jh) => match jh.join() {
                Ok(()) => state
                    .outcome
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .unwrap_or_else(|| ThreadOutcome::ExitedCleanly {
                        captured_stdout: Vec::new(),
                        captured_stderr: Vec::new(),
                    }),
                Err(_) => ThreadOutcome::Died {
                    err: "Thread panicked\n".to_owned(),
                    captured_stdout: Vec::new(),
                    captured_stderr: Vec::new(),
                },
            },
            None => state
                .outcome
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
                .unwrap_or_else(|| ThreadOutcome::ExitedCleanly {
                    captured_stdout: Vec::new(),
                    captured_stderr: Vec::new(),
                }),
        };

        group
            .threads
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&tid);

        if let Some(hid) = self_val.as_ref_target(&vm.heap) {
            if matches!(vm.heap.get(hid), Some(HeapObj::Hash(_))) {
                if vm.is_named_capture_hash(hid)
                    || vm.stash_hashes.contains_key(&hid)
                    || vm.tied_hashes.get_live(hid, &vm.heap).is_some()
                {
                    return Err(vm.err_at("Modification of a read-only value attempted"));
                }
                vm.check_hash_write_allowed(hid, "joined")?;
                vm.check_hash_write_allowed(hid, "state")?;
                let jv = vm.heap.alloc_str_val("joined");
                let (old1, old2) = if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                    (
                        m.insert("joined".to_owned(), Value::ONE),
                        m.insert("state".to_owned(), jv),
                    )
                } else {
                    vm.heap.release(jv);
                    (None, None)
                };
                if let Some(old) = old1 {
                    vm.heap.release(old);
                }
                if let Some(old) = old2 {
                    vm.heap.release(old);
                }
            }
        }

        let grafted = match outcome {
            ThreadOutcome::Returned(ret_pkt) => graft_return_packet(vm, ret_pkt)?,
            ThreadOutcome::ExitedCleanly {
                captured_stdout,
                captured_stderr,
            }
            | ThreadOutcome::Died {
                captured_stdout,
                captured_stderr,
                ..
            } => {
                if let Some(ref mut out) = vm.capture_stdout {
                    out.extend_from_slice(&captured_stdout);
                }
                if let Some(ref mut err) = vm.capture_stderr {
                    err.extend_from_slice(&captured_stderr);
                }
                Vec::new()
            }
        };

        if ctx == Context::List {
            let n = grafted.len() as i64;
            vm.list_buf.clear();
            vm.list_buf.extend(grafted);
            vm.list_written = true;
            return Ok(Value::from_i48_unchecked(n));
        }
        if ctx == Context::Void {
            for v in grafted {
                vm.heap.release(v);
            }
            return Ok(Value::UNDEF);
        }
        // Scalar context
        if state.ctx == ThreadCtx::List {
            let mut it = grafted.into_iter().rev();
            let last = it.next().unwrap_or(Value::UNDEF);
            for v in it {
                vm.heap.release(v);
            }
            Ok(last)
        } else {
            let mut it = grafted.into_iter();
            let first = it.next().unwrap_or(Value::UNDEF);
            for v in it {
                vm.heap.release(v);
            }
            Ok(first)
        }
    }
}

#[cold]
#[inline(never)]
fn threads_detach_native(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    #[cfg(target_arch = "wasm32")]
    {
        return threads_call_impl_wasm(vm, "_detach_impl", args, ctx, false);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = ctx;
        let Some(&self_val) = args.first() else {
            return Ok(Value::UNDEF);
        };
        if let Some(tid) = extract_thread_tid_from_obj(vm, self_val) {
            if let Some(hid) = self_val.as_ref_target(&vm.heap) {
                if matches!(vm.heap.get(hid), Some(HeapObj::Hash(_))) {
                    if vm.is_named_capture_hash(hid)
                        || vm.stash_hashes.contains_key(&hid)
                        || vm.tied_hashes.get_live(hid, &vm.heap).is_some()
                    {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    vm.check_hash_write_allowed(hid, "detached")?;
                    vm.check_hash_write_allowed(hid, "state")?;
                }
            }
            let group = vm_thread_group(vm);
            let state = {
                let map = group.threads.read().unwrap_or_else(|e| e.into_inner());
                map.get(&tid).cloned()
            };
            if let Some(st) = state {
                st.detached.store(true, Ordering::Release);
                // Dropping JoinHandle detaches the OS thread cleanly without blocking.
                let _ = st.join_handle.lock().unwrap_or_else(|e| e.into_inner()).take();
            }
            if let Some(hid) = self_val.as_ref_target(&vm.heap) {
                if matches!(vm.heap.get(hid), Some(HeapObj::Hash(_))) {
                    let dv = vm.heap.alloc_str_val("detached");
                    let (old1, old2) = if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                        (
                            m.insert("detached".to_owned(), Value::ONE),
                            m.insert("state".to_owned(), dv),
                        )
                    } else {
                        vm.heap.release(dv);
                        (None, None)
                    };
                    if let Some(old) = old1 {
                        vm.heap.release(old);
                    }
                    if let Some(old) = old2 {
                        vm.heap.release(old);
                    }
                }
            }
        }
        vm.heap.retain(self_val);
        Ok(self_val)
    }
}

#[cold]
#[inline(never)]
fn should_snapshot_pkg(vm: &Vm, pkg_sym: SymId) -> bool {
    let pkg = vm.interner.resolve(pkg_sym);
    if matches!(
        pkg,
        "threads" | "Test" | "Config" | "Exporter" | "Scalar::Util" | "List::Util"
            | "overload" | "warnings" | "strict" | "utf8" | "re" | "attributes"
            | "Attribute::Handlers" | "Errno" | "POSIX" | "File::Path" | "File::Spec"
            | "File::Spec::Functions" | "File::Spec::Unix" | "Cwd" | "Carp" | "Symbol"
            | "IO" | "B" | "UNIVERSAL" | "CORE" | "PerlIO" | "Encode" | "charnames"
            | "unicore" | "Fcntl" | "File::Basename" | "Time::HiRes" | "Hash::Util"
            | "Scalar::Util::PP" | "Data::Dumper" | "Tie::Hash" | "Tie::Array"
            | "Tie::Scalar" | "Tie::Handle" | "Text::ParseWords"
    ) || pkg.starts_with("threads::")
        || pkg.starts_with("Test::")
        || pkg.starts_with("Config::")
        || pkg.starts_with("IO::")
        || pkg.starts_with("CORE::")
        || pkg.starts_with("PerlIO::")
        || pkg.starts_with("Encode::")
        || pkg.starts_with("Tie::")
        || pkg.starts_with("File::")
    {
        return false;
    }
    true
}

#[cold]
#[inline(never)]
fn snapshot_internal_plex_globs(vm: &Vm) -> HashSet<GcId> {
    let mut set = HashSet::new();
    let limit = (vm.heap.stats.peak_live_objects as u32).saturating_add(16);
    for idx in 0..limit {
        let id = GcId(idx);
        if let Some(HeapObj::Glob(g)) = vm.heap.get(id) {
            if vm.interner.resolve(g.name).starts_with("__perlrs_") {
                set.insert(id);
            }
        }
    }
    set
}

#[cold]
#[inline(never)]
fn record_new_threads_internal_globs(vm: &mut Vm, before: &HashSet<GcId>) {
    let limit = (vm.heap.stats.peak_live_objects as u32).saturating_add(16);
    let mut newly_added = Vec::new();
    for idx in 0..limit {
        let id = GcId(idx);
        if before.contains(&id) {
            continue;
        }
        if let Some(slot) = vm.heap.slot(id) {
            if let HeapObj::Glob(g) = &slot.obj {
                if vm.interner.resolve(g.name).starts_with("__perlrs_") {
                    newly_added.push((id.0, slot.header.gen));
                }
            }
        }
    }
    let live_filter: Vec<(u32, u32)> = {
        let existing = vm.ext_state::<HashSet<(u32, u32)>>(EXT_KEY_THREADS_INTERNAL_GLOBS);
        if let Some(s) = existing {
            if s.len() > 512 {
                s.iter()
                    .copied()
                    .filter(|&(gid, g)| vm.heap.is_alive_gen(GcId(gid), g))
                    .collect()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        }
    };
    let set = vm.ext_state_mut::<HashSet<(u32, u32)>>(EXT_KEY_THREADS_INTERNAL_GLOBS);
    if !live_filter.is_empty() {
        set.clear();
        set.extend(live_filter);
    }
    set.extend(newly_added);
}

#[cold]
#[inline(never)]
fn is_threads_internal_glob(vm: &Vm, id: GcId) -> bool {
    let gen = vm.heap.slot_gen(id);
    vm.ext_state::<HashSet<(u32, u32)>>(EXT_KEY_THREADS_INTERNAL_GLOBS)
        .is_some_and(|s| !s.is_empty() && s.contains(&(id.0, gen)))
}

#[cold]
#[inline(never)]
fn should_snapshot_glob(vm: &Vm, glob_id: GcId, pkg_sym: SymId, name_sym: SymId) -> bool {
    let name = vm.interner.resolve(name_sym);
    if name.is_empty() || name.ends_with("::") {
        return false;
    }
    if matches!(
        name,
        "ISA" | "EXPORT" | "EXPORT_OK" | "EXPORT_TAGS" | "VERSION" | "AUTOLOAD" | "DESTROY"
            | "FIELDS" | "OVERLOAD"
    ) {
        return false;
    }
    if !should_snapshot_pkg(vm, pkg_sym) {
        return false;
    }
    let pkg = vm.interner.resolve(pkg_sym);
    if pkg == "main" {
        let b0 = name.as_bytes()[0];
        if !(b0.is_ascii_alphabetic() || b0 == b'_') {
            return false;
        }
        if matches!(
            name,
            "_" | "INC" | "ENV" | "SIG" | "ARGV" | "ARGVOUT" | "STDIN" | "STDOUT" | "STDERR"
                | "DATA" | "TODO" | "Level" | "NO_ENDING" | "Tests_Are_Passing"
                | "IS_ASCII" | "IS_EBCDIC" | "WARNING_BITS"
        ) {
            return false;
        }
        if name.starts_with("__perlrs_") {
            if is_threads_internal_glob(vm, glob_id) {
                return false;
            }
            return name.starts_with("__perlrs_plex_")
                || name.starts_with("__perlrs_state_")
                || name.starts_with("__perlrs_cstate_")
                || name.starts_with("__perlrs_ff_");
        }
    }
    true
}

#[cold]
#[inline(never)]
fn collect_threads_internal_excludes(vm: &Vm, self_val: Option<Value>, args_ref: Option<Value>, limit: u32) -> HashSet<GcId> {
    let mut exclude = HashSet::new();
    let mut work = Vec::new();

    if let Some(sv) = self_val {
        if let Some(id) = sv.as_heap() {
            if exclude.insert(id) {
                work.push(id);
            }
        }
    }
    if let Some(av) = args_ref {
        if let Some(id) = av.as_heap() {
            exclude.insert(id);
        }
        if let Some(tid) = av.as_ref_target(&vm.heap) {
            exclude.insert(tid);
        }
    }

    for idx in 0..limit {
        let id = GcId(idx);
        let Some(slot) = vm.heap.slot(id) else {
            continue;
        };
        if let HeapObj::Glob(g) = &slot.obj {
            let pkg = vm.interner.resolve(g.package);
            if pkg == "threads" || pkg.starts_with("threads::") {
                for opt in [g.scalar, g.array, g.hash, g.code.and_then(|v| v.as_heap())] {
                    if let Some(gid) = opt {
                        if exclude.insert(gid) {
                            work.push(gid);
                        }
                    }
                }
            }
        }
    }

    // Walk immediate internal containers of `threads` closures (`$CUR_TID`, `%THREADS`, `@PENDING`, `$MAIN_THR`, `$self`)
    while let Some(id) = work.pop() {
        let Some(slot) = vm.heap.slot(id) else {
            continue;
        };
        match &slot.obj {
            HeapObj::Closure { upvalues, package, .. } => {
                let pkg = vm.interner.resolve(*package);
                if pkg == "threads" || pkg.starts_with("threads::") {
                    for &uid in upvalues {
                        if exclude.insert(uid) {
                            work.push(uid);
                        }
                    }
                }
            }
            HeapObj::Ref(target) => {
                if exclude.insert(*target) {
                    work.push(*target);
                }
            }
            HeapObj::ScalarCell(inner) => {
                if let Some(cid) = inner.as_heap() {
                    if exclude.insert(cid) {
                        work.push(cid);
                    }
                }
            }
            HeapObj::Array(elems) => {
                // Stop before recursing into user-supplied code/args stored inside `$self`
                for &ev in elems {
                    if let Some(cid) = ev.as_heap() {
                        if matches!(
                            vm.heap.get(cid),
                            Some(HeapObj::Ref(_) | HeapObj::Hash(_) | HeapObj::Array(_))
                        ) && exclude.insert(cid)
                        {
                            work.push(cid);
                        }
                    }
                }
            }
            HeapObj::Hash(m) => {
                for (k, ev) in m.entries_vec() {
                    if matches!(k.as_str(), "code" | "args" | "res") {
                        if let Some(cid) = ev.as_heap() {
                            exclude.insert(cid);
                        }
                        continue;
                    }
                    if let Some(cid) = ev.as_heap() {
                        if exclude.insert(cid) {
                            work.push(cid);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    exclude
}

#[allow(dead_code)]
#[cold]
#[inline(never)]
fn threads_snapshot_state_internal(
    vm: &mut Vm,
    code_val: Option<Value>,
    self_val: Option<Value>,
    args_ref: Option<Value>,
    cur_tid: i64,
) {

    vm.ext_state_mut::<Vec<i64>>(EXT_KEY_THREAD_TID_STACK)
        .push(cur_tid);
    vm.ext_state_mut::<Vec<Vec<(u32, u32)>>>(EXT_KEY_THREAD_LOCK_STACK)
        .push(Vec::new());

    let limit = (vm.heap.stats.peak_live_objects as u32).saturating_add(16);
    let threads_pkg = vm.interner.intern("threads");
    let lock_guard_pkg = vm.interner.intern("threads::shared::_LockGuard");
    let exclude = collect_threads_internal_excludes(vm, self_val, args_ref, limit);

    let mut dir_positions = Vec::new();
    let mut scalar_ids: Vec<(GcId, u32)> = Vec::new();
    let mut empty_glob_scalars: Vec<(GcId, u32)> = Vec::new();
    let mut array_ids: Vec<(GcId, u32)> = Vec::new();
    let mut hash_ids: Vec<(GcId, u32)> = Vec::new();

    let mut visited = HashSet::new();
    let mut worklist: Vec<GcId> = Vec::new();

    let enqueue = |id: GcId, exclude: &HashSet<GcId>, visited: &mut HashSet<GcId>, worklist: &mut Vec<GcId>| {
        if !exclude.contains(&id) && visited.insert(id) {
            worklist.push(id);
        }
    };

    // 1. Seed from thread entry `$code` closure (captures lexical scalars, arrays, hashes, refs)
    if let Some(cv) = code_val {
        if let Some(id) = cv.as_heap() {
            enqueue(id, &exclude, &mut visited, &mut worklist);
        }
    }
    // 2. Seed from thread `@args` elements (cloning passed refs/containers while skipping the wrapper array itself)
    if let Some(av) = args_ref {
        if let Some(aid) = av.as_ref_target(&vm.heap) {
            if let Some(HeapObj::Array(elems)) = vm.heap.get(aid) {
                for &ev in elems {
                    if let Some(id) = ev.as_heap() {
                        enqueue(id, &exclude, &mut visited, &mut worklist);
                    }
                }
            }
        }
    }
    // 3. Seed from open directory handles and user-package globs (scalars, arrays, hashes, and sub closures/state vars)
    for idx in 0..limit {
        let id = GcId(idx);
        let Some(slot) = vm.heap.slot(id) else {
            continue;
        };
        let gen = slot.header.gen;
        match &slot.obj {
            HeapObj::Io(io) => {
                if let IoInner::DirRead(_, pos) = io.inner {
                    dir_positions.push((id, gen, pos));
                }
            }
            HeapObj::Glob(g) => {
                if !should_snapshot_glob(vm, id, g.package, g.name) {
                    continue;
                }
                match g.scalar {
                    Some(cid) => enqueue(cid, &exclude, &mut visited, &mut worklist),
                    None => empty_glob_scalars.push((id, gen)),
                }
                if let Some(aid) = g.array {
                    enqueue(aid, &exclude, &mut visited, &mut worklist);
                }
                if let Some(hid) = g.hash {
                    enqueue(hid, &exclude, &mut visited, &mut worklist);
                }
                if let Some(code_id) = g.code.and_then(|v| v.as_heap()) {
                    if let Some(HeapObj::Closure { package, .. }) = vm.heap.get(code_id) {
                        if should_snapshot_pkg(vm, *package) {
                            enqueue(code_id, &exclude, &mut visited, &mut worklist);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // 4. Transitively walk closure upvalues & reachable non-shared mutable containers
    while let Some(id) = worklist.pop() {
        if exclude.contains(&id) || is_shared_id(vm, id) {
            continue;
        }
        if vm.heap.blessed(id) == Some(threads_pkg)
            || vm.heap.blessed(id) == Some(lock_guard_pkg)
        {
            continue;
        }
        let Some(slot) = vm.heap.slot(id) else {
            continue;
        };
        let gen = slot.header.gen;
        match &slot.obj {
            HeapObj::ScalarCell(inner) => {
                if !vm.tied_scalars.contains_live(id, &vm.heap)
                    && !vm.readonly_ids.contains_key(&id)
                {
                    scalar_ids.push((id, gen));
                }
                if let Some(cid) = inner.as_heap() {
                    enqueue(cid, &exclude, &mut visited, &mut worklist);
                }
            }
            HeapObj::Array(elems) => {
                if !vm.tied_arrays.contains_live(id, &vm.heap) {
                    array_ids.push((id, gen));
                    for &ev in elems {
                        if let Some(cid) = ev.as_heap() {
                            enqueue(cid, &exclude, &mut visited, &mut worklist);
                        }
                    }
                }
            }
            HeapObj::Hash(m) => {
                if !vm.tied_hashes.contains_live(id, &vm.heap)
                    && vm.stash_hash_pkg(id).is_none()
                {
                    hash_ids.push((id, gen));
                    m.for_each_child(|cid| {
                        enqueue(cid, &exclude, &mut visited, &mut worklist);
                    });
                }
            }
            HeapObj::Ref(target) => {
                enqueue(*target, &exclude, &mut visited, &mut worklist);
            }
            HeapObj::Closure { upvalues, package, .. } => {
                if should_snapshot_pkg(vm, *package) {
                    for &uid in upvalues {
                        enqueue(uid, &exclude, &mut visited, &mut worklist);
                    }
                }
            }
            HeapObj::LvalueElem { container, key, .. } => {
                enqueue(*container, &exclude, &mut visited, &mut worklist);
                if let Some(kid) = key.as_heap() {
                    enqueue(kid, &exclude, &mut visited, &mut worklist);
                }
            }
            HeapObj::Glob(g) => {
                if should_snapshot_glob(vm, id, g.package, g.name) {
                    for opt in [g.scalar, g.array, g.hash, g.code.and_then(|v| v.as_heap())] {
                        if let Some(gid) = opt {
                            enqueue(gid, &exclude, &mut visited, &mut worklist);
                        }
                    }
                }
            }
            // Do not follow WeakRef targets (prevents perturbing weak refcounts) or leaf values
            _ => {}
        }
    }

    let mut scalars = Vec::with_capacity(scalar_ids.len());
    for (cid, cgen) in scalar_ids {
        let v = vm.heap.cell_get(cid);
        vm.heap.retain(v);
        scalars.push((cid, cgen, v));
    }

    let mut arrays = Vec::with_capacity(array_ids.len());
    for (aid, agen) in array_ids {
        if let Some(HeapObj::Array(arr)) = vm.heap.get(aid) {
            let elems = arr.clone();
            for &ev in &elems {
                vm.heap.retain(ev);
            }
            arrays.push((aid, agen, elems));
        }
    }

    let mut hashes = Vec::with_capacity(hash_ids.len());
    for (hid, hgen) in hash_ids {
        if let Some(HeapObj::Hash(m)) = vm.heap.get(hid) {
            let entries = m.entries_vec();
            for &(_, ev) in &entries {
                vm.heap.retain(ev);
            }
            hashes.push((hid, hgen, entries));
        }
    }

    vm.ext_state_mut::<Vec<ThreadSnapshot>>(EXT_KEY_THREAD_SNAPS)
        .push(ThreadSnapshot {
            dir_positions,
            scalars,
            empty_glob_scalars,
            arrays,
            hashes,
        });
}

#[allow(dead_code)]
#[cold]
#[inline(never)]
fn threads_restore_state_internal(vm: &mut Vm) {
    let _ = vm.ext_state_mut::<Vec<i64>>(EXT_KEY_THREAD_TID_STACK).pop();
    let _ = vm
        .ext_state_mut::<Vec<Vec<(u32, u32)>>>(EXT_KEY_THREAD_LOCK_STACK)
        .pop();
    drain_thread_held_shared_locks(vm);

    let snap = vm
        .ext_state_mut::<Vec<ThreadSnapshot>>(EXT_KEY_THREAD_SNAPS)
        .pop();
    let Some(snap) = snap else {
        return;
    };

    for (io_id, gen, pos) in snap.dir_positions {
        if vm.heap.is_alive_gen(io_id, gen) {
            if let Some(HeapObj::Io(io)) = vm.heap.get_mut(io_id) {
                if let IoInner::DirRead(ref entries, ref mut cur_pos) = io.inner {
                    *cur_pos = pos.min(entries.len());
                }
            }
        }
    }

    for (cid, gen, saved_val) in snap.scalars {
        if vm.heap.is_alive_gen(cid, gen)
            && !is_shared_id(vm, cid)
            && !vm.tied_scalars.contains_live(cid, &vm.heap)
            && !vm.is_readonly(cid)
        {
            vm.heap.cell_set(cid, saved_val);
        }
        vm.heap.release(saved_val);
    }

    for (gid, gen) in snap.empty_glob_scalars {
        if vm.heap.is_alive_gen(gid, gen) {
            let cid_opt = match vm.heap.get(gid) {
                Some(HeapObj::Glob(g)) => g.scalar,
                _ => None,
            };
            if let Some(cid) = cid_opt {
                if !is_shared_id(vm, cid)
                    && !vm.tied_scalars.contains_live(cid, &vm.heap)
                    && !vm.is_readonly(cid)
                {
                    vm.heap.cell_set(cid, Value::UNDEF);
                }
            }
        }
    }

    for (aid, gen, elems) in snap.arrays {
        let has_ro_elem = !vm.readonly_array_elems.is_empty()
            && vm
                .readonly_array_elems
                .iter()
                .any(|&(a, g, _)| a == aid && g == gen);
        if vm.heap.is_alive_gen(aid, gen)
            && !is_shared_id(vm, aid)
            && !vm.tied_arrays.contains_live(aid, &vm.heap)
            && !vm.is_readonly(aid)
            && !vm.is_readonly_match_array(aid)
            && !has_ro_elem
        {
            let old = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(aid) {
                Some(std::mem::replace(arr, elems))
            } else {
                None
            };
            if let Some(old_elems) = old {
                if !vm.elem_ref_cells.is_empty() {
                    vm.splice_array_elem_refs(aid, 0, &old_elems, 0);
                }
                if !vm.readonly_array_elems.is_empty() {
                    vm.clear_readonly_array_elems_for_array(aid);
                }
                vm.deleted_array_slots.remove(&aid);
                for ev in old_elems {
                    vm.heap.release(ev);
                }
            }
        } else {
            for ev in elems {
                vm.heap.release(ev);
            }
        }
    }

    for (hid, gen, entries) in snap.hashes {
        let has_ro_key = !vm.readonly_hash_keys.is_empty()
            && vm
                .readonly_hash_keys
                .iter()
                .any(|&(h, g, _)| h == hid && g == gen);
        if vm.heap.is_alive_gen(hid, gen)
            && !is_shared_id(vm, hid)
            && !vm.tied_hashes.contains_live(hid, &vm.heap)
            && !vm.is_readonly(hid)
            && !vm.is_hash_restricted(hid)
            && !vm.is_named_capture_hash(hid)
            && !has_ro_key
            && vm.check_hash_clear_allowed(hid).is_ok()
        {
            let mut restored = PerlHash::with_capacity(entries.len());
            for (k, v) in entries {
                restored.insert(k, v);
            }
            let old = if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                Some(std::mem::replace(m.as_mut(), restored))
            } else {
                None
            };
            if let Some(old_h) = old {
                for ev in old_h.into_values_vec() {
                    vm.heap.release(ev);
                }
            }
        } else {
            for (_, ev) in entries {
                vm.heap.release(ev);
            }
        }
    }
}

// =========================================================================
// overload (import / unimport / constant / remove_constant / StrVal / etc.)
// =========================================================================

#[cold]
#[inline(never)]
fn overload_const_bit(cat: &str) -> Option<i64> {
    match cat {
        "integer" => Some(0x0000_1000),
        "float" => Some(0x0000_2000),
        "binary" => Some(0x0000_4000),
        "q" => Some(0x0000_8000),
        "qr" => Some(0x0001_0000),
        _ => None,
    }
}

#[inline(never)]
fn clone_as_readonly_const_cold(vm: &mut Vm, v: Value) -> (Value, bool) {
    let Some(id) = v.as_heap() else {
        return (v, false);
    };
    let was_utf8 = vm.heap.is_utf8_flag(id);
    let was_tainted = vm.taint_mode != 0 && vm.is_value_tainted(v);
    let cloned_id = match vm.heap.get(id) {
        Some(HeapObj::Str(s)) => {
            let s = s.clone();
            let nid = vm.heap.alloc(HeapObj::Str(s));
            if was_utf8 {
                vm.heap.set_utf8_flag(nid, true);
            }
            Some(nid)
        }
        Some(HeapObj::DualVar(dv)) => { let (num, iv, str_val) = (dv.num, dv.iv, dv.str_val.clone());
            let (num, iv, str_val) = (num, iv, str_val.clone());
            let nid = vm.heap.alloc(HeapObj::DualVar(Box::new(crate::gc::DualVarData { num, iv, str_val })));
            if was_utf8 {
                vm.heap.set_utf8_flag(nid, true);
            }
            Some(nid)
        }
        Some(HeapObj::BigInt(n)) => {
            let n = *n;
            Some(vm.heap.alloc(HeapObj::BigInt(n)))
        }
        Some(HeapObj::Ref(target)) => {
            let target = *target;
            vm.heap.retain_id(target);
            Some(vm.heap.alloc(HeapObj::Ref(target)))
        }
        Some(HeapObj::Glob(g)) => {
            let copied = crate::gc::GlobObj {
                package: g.package,
                name: g.name,
                scalar: g.scalar,
                array: g.array,
                hash: g.hash,
                code: g.code,
                io: g.io,
                format: g.format,
            };
            if let Some(x) = copied.scalar {
                vm.heap.retain_id(x);
            }
            if let Some(x) = copied.array {
                vm.heap.retain_id(x);
            }
            if let Some(x) = copied.hash {
                vm.heap.retain_id(x);
            }
            if let Some(x) = copied.code {
                vm.heap.retain(x);
            }
            if let Some(x) = copied.io {
                vm.heap.retain_id(x);
            }
            if let Some(x) = copied.format {
                vm.heap.retain_id(x);
            }
            Some(vm.heap.alloc(HeapObj::Glob(Box::new(copied))))
        }
        _ => None,
    };
    if let Some(nid) = cloned_id {
        vm.set_readonly(nid, true);
        let nv = Value::from_heap(nid);
        if was_tainted {
            let tv = vm.taint_value(nv);
            if let Some(tid) = tv.as_heap() {
                vm.set_readonly(tid, true);
            }
            vm.heap.release_id(nid);
            return (tv, true);
        }
        (nv, true)
    } else {
        (v, false)
    }
}

#[inline(never)]
fn register_constants_from_args(vm: &mut Vm, caller_pkg: SymId, import_args: &[Value]) -> VmResult<()> {
    let check_const_name = |vm: &Vm, name: &str| -> VmResult<()> {
        let valid = !name.is_empty()
            && name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b >= 0x80)
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80 || b == b':');
        if !valid {
            return Err(vm.err_at(&format!("Constant name '{}' is invalid", name)));
        }
        Ok(())
    };
    if import_args.len() == 1 {
        let a0 = vm.deref_lvalue_owned(import_args[0])?;
        let hid_opt = a0.as_ref_target(&vm.heap);
        if let Some(hid) = hid_opt {
            if vm.is_named_capture_hash(hid) && vm.named_hashes_dirty {
                if let Err(e) = vm.flush_named_capture_hashes() {
                    if a0.is_heap() {
                        vm.heap.release(a0);
                    }
                    return Err(e);
                }
            }
        }
        let hash_entries: Option<Vec<(String, Value)>> = hid_opt.and_then(|hid| match vm.heap.get(hid) {
            Some(HeapObj::Hash(m)) => Some(m.entries_vec()),
            _ => None,
        });
        if let Some(entries) = hash_entries {
            for (k, v) in entries {
                if let Err(e) = check_const_name(vm, &k).and_then(|()| vm.check_stash_write_allowed(caller_pkg, &k)) {
                    if a0.is_heap() {
                        vm.heap.release(a0);
                    }
                    return Err(e);
                }
                let sym = vm.interner.intern(&k);
                let dv = match vm.deref_lvalue_owned(v) {
                    Ok(dv) => dv,
                    Err(e) => {
                        if a0.is_heap() {
                            vm.heap.release(a0);
                        }
                        return Err(e);
                    }
                };
                let (cv, owned) = clone_as_readonly_const_cold(vm, dv);
                vm.register_constant_sub(caller_pkg, sym, cv);
                if owned {
                    vm.heap.release(cv);
                }
                if dv.is_heap() {
                    vm.heap.release(dv);
                }
            }
        } else {
            let name = a0.to_perl_string(&vm.heap, &vm.interner).into_owned();
            if let Err(e) = check_const_name(vm, &name).and_then(|()| vm.check_stash_write_allowed(caller_pkg, &name)) {
                if a0.is_heap() {
                    vm.heap.release(a0);
                }
                return Err(e);
            }
            let sym = vm.interner.intern(&name);
            vm.register_constant_list_sub(caller_pkg, sym, Vec::new());
            vm.const_subs.insert((caller_pkg, sym));
            vm.sub_proto_cache.insert((caller_pkg, sym), String::new());
        }
        if a0.is_heap() {
            vm.heap.release(a0);
        }
    } else if import_args.len() == 2 {
        let n_val = vm.deref_lvalue_owned(import_args[0])?;
        let name = n_val.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if n_val.is_heap() {
            vm.heap.release(n_val);
        }
        check_const_name(vm, &name)?;
        vm.check_stash_write_allowed(caller_pkg, &name)?;
        let val = vm.deref_lvalue_owned(import_args[1])?;
        let sym = vm.interner.intern(&name);
        let (cv, owned) = clone_as_readonly_const_cold(vm, val);
        vm.register_constant_sub(caller_pkg, sym, cv);
        if owned {
            vm.heap.release(cv);
        }
        if val.is_heap() {
            vm.heap.release(val);
        }
    } else if import_args.len() > 2 {
        let n_val = vm.deref_lvalue_owned(import_args[0])?;
        let name = n_val.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if n_val.is_heap() {
            vm.heap.release(n_val);
        }
        check_const_name(vm, &name)?;
        vm.check_stash_write_allowed(caller_pkg, &name)?;
        let sym = vm.interner.intern(&name);
        let mut owned_vals: Vec<Value> = Vec::new();
        let mut vals: Vec<Value> = Vec::with_capacity(import_args.len() - 1);
        for &v in &import_args[1..] {
            let dv = match vm.deref_lvalue_owned(v) {
                Ok(dv) => dv,
                Err(e) => {
                    for ov in owned_vals {
                        vm.heap.release(ov);
                    }
                    return Err(e);
                }
            };
            let (cv, owned) = clone_as_readonly_const_cold(vm, dv);
            if owned {
                owned_vals.push(cv);
                if dv.is_heap() {
                    vm.heap.release(dv);
                }
            } else if dv.is_heap() {
                owned_vals.push(dv);
            }
            vals.push(cv);
        }
        vm.register_constant_list_sub(caller_pkg, sym, vals);
        vm.const_subs.insert((caller_pkg, sym));
        vm.sub_proto_cache.insert((caller_pkg, sym), String::new());
        for ov in owned_vals {
            vm.heap.release(ov);
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn constant_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let c_pkg = vm.interner.intern("constant");
    let cur_pkg = vm.current_package();
    let caller_pkg = if cur_pkg == c_pkg {
        vm.caller_package()
    } else {
        cur_pkg
    };
    if args.len() > 1 {
        register_constants_from_args(vm, caller_pkg, &args[1..])?;
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn overload_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let ol_pkg = vm.interner.intern("overload");
    let cur_pkg = vm.current_package();
    let caller_pkg = if cur_pkg == ol_pkg { vm.caller_package() } else { cur_pkg };
    let mut i = 1;
    while i + 1 < args.len() {
        let op = args[i].to_perl_string(&vm.heap, &vm.interner).into_owned();
        let handler = args[i + 1];
        vm.set_overload_checked(caller_pkg, op, handler)?;
        i += 2;
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn overload_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let ol_pkg = vm.interner.intern("overload");
    let cur_pkg = vm.current_package();
    let caller_pkg = if cur_pkg == ol_pkg { vm.caller_package() } else { cur_pkg };
    let ops: Vec<String> = if args.len() <= 1 {
        vm.overloads
            .keys()
            .filter(|(p, _)| *p == caller_pkg)
            .map(|(_, k)| k.clone())
            .collect()
    } else {
        args[1..]
            .iter()
            .map(|&a| a.to_perl_string(&vm.heap, &vm.interner).into_owned())
            .collect()
    };
    for op in &ops {
        let stash_key = format!("({}", op);
        vm.check_stash_write_allowed(caller_pkg, &stash_key)?;
    }
    for op in ops {
        if let Some(old) = vm.remove_overload(caller_pkg, op) {
            vm.heap.release(old);
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn overload_constant(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut i = 0;
    if args.len() % 2 == 1 {
        if let Some(first) = args.first() {
            if first.to_perl_string(&vm.heap, &vm.interner) == "overload" {
                i = 1;
            }
        }
    }
    let h_sym = vm.interner.intern("^H");
    let h_cid = vm.ensure_global_scalar_cell(SymId::MAIN, h_sym);
    if vm.is_readonly(h_cid) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let mut h_bits = vm.get_global_scalar(SymId::MAIN, h_sym).to_i64(&vm.heap);
    let hid = vm.get_global_hash(SymId::MAIN, h_sym);
    let mut pending_ops: Vec<(String, Value)> = Vec::new();
    while i + 1 < args.len() {
        let cat = args[i].to_perl_string(&vm.heap, &vm.interner).into_owned();
        let handler = args[i + 1];
        if let Some(bit) = overload_const_bit(&cat) {
            if handler.is_defined(&vm.heap) {
                if vm.is_named_capture_hash(hid) {
                    return Err(vm.err_at("Modification of a read-only value attempted"));
                }
                vm.check_hash_write_allowed(hid, &cat)?;
                h_bits |= bit | 0x0002_0000;
                pending_ops.push((cat, handler));
            }
        }
        i += 2;
    }
    let nv = Value::from_i64(h_bits, &mut vm.heap);
    let res = vm.set_global_scalar_checked(SymId::MAIN, h_sym, nv);
    vm.heap.release(nv);
    res?;
    for (cat, handler) in pending_ops {
        if let Some(tie_obj) = vm.tied_hashes.get_live(hid, &vm.heap) {
            let kv = vm.heap.alloc_str(cat);
            let res = call_tied_inc_method(vm, tie_obj, "STORE", &[kv, handler]);
            vm.heap.release(kv);
            if let Some(rv) = res? {
                vm.heap.release(rv);
            }
        } else {
            vm.heap.retain(handler);
            let old = if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                m.insert(cat, handler)
            } else {
                vm.heap.release(handler);
                None
            };
            if let Some(ov) = old {
                vm.heap.release(ov);
            }
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn overload_remove_constant(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut i = 0;
    if let Some(first) = args.first() {
        if first.to_perl_string(&vm.heap, &vm.interner) == "overload" {
            i = 1;
        }
    }
    let cats: Vec<String> = if i >= args.len() {
        vec!["integer", "float", "binary", "q", "qr"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    } else {
        args[i..]
            .iter()
            .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
            .collect()
    };
    let h_sym = vm.interner.intern("^H");
    let h_cid = vm.ensure_global_scalar_cell(SymId::MAIN, h_sym);
    if vm.is_readonly(h_cid) {
        return Err(vm.err_at("Modification of a read-only value attempted"));
    }
    let mut h_bits = vm.get_global_scalar(SymId::MAIN, h_sym).to_i64(&vm.heap);
    let hid = vm.get_global_hash(SymId::MAIN, h_sym);
    let mut pending_del: Vec<String> = Vec::new();
    for cat in cats {
        if let Some(bit) = overload_const_bit(&cat) {
            if vm.is_named_capture_hash(hid) {
                return Err(vm.err_at("Modification of a read-only value attempted"));
            }
            vm.check_hash_delete_allowed(hid, &cat)?;
            h_bits &= !bit;
            pending_del.push(cat);
        }
    }
    let nv = Value::from_i64(h_bits, &mut vm.heap);
    let res = vm.set_global_scalar_checked(SymId::MAIN, h_sym, nv);
    vm.heap.release(nv);
    res?;
    for cat in pending_del {
        if let Some(tie_obj) = vm.tied_hashes.get_live(hid, &vm.heap) {
            let kv = vm.heap.alloc_str(cat);
            let res = call_tied_inc_method(vm, tie_obj, "DELETE", &[kv]);
            vm.heap.release(kv);
            if let Some(rv) = res? {
                vm.heap.release(rv);
            }
        } else {
            let old = if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                m.remove(&cat)
            } else {
                None
            };
            if let Some(ov) = old {
                vm.heap.release(ov);
            }
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn overload_overloaded(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::FALSE);
    };
    Ok(if vm.is_overloaded(v) { Value::ONE } else { Value::FALSE })
}

#[cold]
#[inline(never)]
fn overload_addrref(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    if let Some(tid) = v.as_blessable_or_target(&vm.heap) {
        let rt = vm.heap.reftype_str(tid);
        let addr = tid.0 as usize + 0x1000_0000;
        let s = if let Some(cls) = vm.heap.blessed(tid) {
            format!("{}={}(0x{:x})", vm.interner.resolve(cls), rt, addr)
        } else {
            format!("{}(0x{:x})", rt, addr)
        };
        return Ok(vm.heap.alloc_str(s));
    }
    Ok(vm.heap.alloc_str(v.to_perl_string(&vm.heap, &vm.interner).into_owned()))
}

#[cold]
#[inline(never)]
fn overload_strval(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    overload_addrref(vm, args, ctx)
}

#[cold]
#[inline(never)]
fn overload_method(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let obj = args[0];
    let op = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
    let pkg_opt = obj
        .as_blessable_or_target(&vm.heap)
        .and_then(|tid| vm.heap.blessed(tid))
        .or_else(|| {
            let s = obj.to_perl_string(&vm.heap, &vm.interner).into_owned();
            if s.is_empty() { None } else { Some(vm.interner.intern(&s)) }
        });
    let Some(pkg) = pkg_opt else {
        return Ok(Value::UNDEF);
    };
    let mro = vm.linear_isa(pkg);
    for &cls in &mro {
        if let Some(&h) = vm.overloads.get(&(cls, op.clone())) {
            if h.as_heap()
                .and_then(|id| vm.heap.get(id))
                .is_some_and(|o| matches!(o, HeapObj::Closure { .. }))
            {
                vm.heap.retain(h);
                return Ok(h);
            }
            if h.is_defined(&vm.heap) {
                let mname = h.to_perl_string(&vm.heap, &vm.interner).into_owned();
                if !mname.is_empty() {
                    let msym = vm.interner.intern(&mname);
                    for &mcls in &mro {
                        if let Some(cv) = vm.find_sub_in_pkg(mcls, msym) {
                            vm.heap.retain(cv);
                            return Ok(cv);
                        }
                    }
                }
            }
            vm.heap.retain(h);
            return Ok(h);
        }
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
fn overload_resolve_qr(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let raw = args.first().copied().unwrap_or(Value::UNDEF);
    let (v, owned) = if let Some(cid) = raw.as_heap().filter(|id| {
        matches!(vm.heap.get(*id), Some(HeapObj::ScalarCell(_)))
    }) {
        (vm.read_cell_maybe_tied(cid)?, true)
    } else {
        (vm.deref_lvalue_owned(raw)?, true)
    };
    if !vm.overloads.is_empty() && vm.is_overloaded(v) {
        if let Some(res) = vm.call_unary_overload(v, "qr") {
            let rv = res?;
            if owned {
                vm.heap.release(v);
            }
            return Ok(rv);
        }
        if vm.find_overload(v, ".").is_some() {
            return Ok(v);
        }
        let mut cur = v;
        let mut cur_owned = owned;
        for _ in 0..16 {
            let is_rx = cur
                .as_blessable_or_target(&vm.heap)
                .is_some_and(|id| matches!(vm.heap.get(id), Some(HeapObj::Regex(_))));
            if is_rx || !vm.is_overloaded(cur) || vm.find_overload(cur, ".").is_some() {
                break;
            }
            if let Some(res) = vm.call_unary_overload(cur, "\"\"") {
                let rv = match res {
                    Ok(x) => x,
                    Err(e) => {
                        if cur_owned {
                            vm.heap.release(cur);
                        }
                        return Err(e);
                    }
                };
                if cur_owned {
                    vm.heap.release(cur);
                }
                cur = rv;
                cur_owned = true;
            } else {
                break;
            }
        }
        return Ok(cur);
    }
    Ok(v)
}

// =========================================================================
// re::import / re::unimport / re::regmust
// =========================================================================

#[cold]
#[inline(never)]
fn re_merge_flags(cur: &str, spec: &str, remove: bool) -> String {
    let mut flags: Vec<char> = cur.chars().collect();
    let mut neg = remove;
    let mut seen_a = 0u8;
    let mut seen_x = 0u8;
    for ch in spec.chars() {
        if ch == '-' {
            neg = !remove;
            continue;
        }
        if matches!(ch, 'd' | 'u' | 'l' | 'a') {
            if !neg {
                flags.retain(|&c| !matches!(c, 'd' | 'u' | 'l' | 'a'));
                if ch == 'a' {
                    seen_a = seen_a.saturating_add(1).min(2);
                    for _ in 0..seen_a {
                        flags.push('a');
                    }
                } else {
                    seen_a = 0;
                    flags.push(ch);
                }
            } else {
                flags.retain(|&c| c != ch);
            }
        } else if ch == 'x' {
            if !neg {
                seen_x = seen_x.saturating_add(1).min(2);
                flags.retain(|&c| c != 'x');
                for _ in 0..seen_x {
                    flags.push('x');
                }
            } else {
                flags.retain(|&c| c != 'x');
            }
        } else if matches!(ch, 'm' | 's' | 'i' | 'p' | 'n') {
            if !neg {
                if !flags.contains(&ch) {
                    flags.push(ch);
                }
            } else {
                flags.retain(|&c| c != ch);
            }
        }
    }
    flags.into_iter().collect()
}

#[cold]
#[inline(never)]
fn re_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let re_pkg = vm.interner.intern("re");
    let cur_pkg = vm.current_package();
    let to_pkg = if cur_pkg == re_pkg { vm.caller_package() } else { cur_pkg };
    let h_sym = vm.interner.intern("^H");
    let h_cid = vm.ensure_global_scalar_cell(SymId::MAIN, h_sym);
    let mut h_bits = vm.get_global_scalar(SymId::MAIN, h_sym).to_i64(&vm.heap);
    let mut h_changed = false;
    let mut exports: Vec<Value> = Vec::new();
    let mut hint_ops: Vec<(&'static str, Option<String>)> = Vec::new();
    let mut new_re_debug: Option<bool> = None;
    let mut pending_re_flags: Option<String> = None;

    let mut args_iter = args.iter().skip(1).peekable();
    while let Some(&arg) = args_iter.next() {
        let s = arg.to_perl_string(&vm.heap, &vm.interner).into_owned();
        match s.as_str() {
            "debug" | "debugcolor" | "DEBUG" | "DEBUGCOLOR" => {
                if vm.is_readonly(h_cid) {
                    return Err(vm.err_at("Modification of a read-only value attempted"));
                }
                hint_ops.push(("re/debug", Some("1".to_owned())));
                hint_ops.push(("re/debug_mode", Some("ALL".to_owned())));
                new_re_debug = Some(true);
                h_bits |= 0x0002_0000;
                h_changed = true;
            }
            "Debug" | "Debugcolor" => {
                if vm.is_readonly(h_cid) {
                    return Err(vm.err_at("Modification of a read-only value attempted"));
                }
                let mut mode = String::new();
                for &m_arg in args_iter.by_ref() {
                    let ms = m_arg.to_perl_string(&vm.heap, &vm.interner);
                    if !mode.is_empty() {
                        mode.push(',');
                    }
                    mode.push_str(ms.trim());
                }
                if mode.is_empty() {
                    mode.push_str("ALL");
                }
                hint_ops.push(("re/debug", Some("1".to_owned())));
                hint_ops.push(("re/debug_mode", Some(mode)));
                new_re_debug = Some(true);
                h_bits |= 0x0002_0000;
                h_changed = true;
                break;
            }
            "eval" => {
                if vm.is_readonly(h_cid) {
                    return Err(vm.err_at("Modification of a read-only value attempted"));
                }
                h_bits |= 0x0020_0000;
                h_changed = true;
            }
            "taint" => {
                if vm.is_readonly(h_cid) {
                    return Err(vm.err_at("Modification of a read-only value attempted"));
                }
                h_bits |= 0x0010_0000;
                h_changed = true;
            }
            "strict" => {
                if vm.is_readonly(h_cid) {
                    return Err(vm.err_at("Modification of a read-only value attempted"));
                }
                hint_ops.push(("re/strict", Some("1".to_owned())));
                // Perl 5 re.pm: `use re 'strict'` enables `regexp` warnings if not already on.
                let wb_sym = vm.interner.intern("^WARNING_BITS");
                let cur_wb = vm.get_global_scalar(SymId::MAIN, wb_sym);
                let regexp_already_on = cur_wb.is_defined(&vm.heap) && {
                    let s = cur_wb.to_perl_string(&vm.heap, &vm.interner);
                    s.chars().nth(5).is_some_and(|ch| ((ch as u8) & 0x01) != 0)
                };
                if !regexp_already_on {
                    let rv = vm.heap.alloc_str_slice("regexp");
                    let res = pragma_update_warning_bits(vm, false, Some(&[rv]));
                    vm.heap.release(rv);
                    res?;
                    hint_ops.push(("re_strict", Some("1".to_owned())));
                }
                h_bits |= 0x0002_0000;
                h_changed = true;
            }
            f if f.starts_with('/') => {
                if vm.is_readonly(h_cid) {
                    return Err(vm.err_at("Modification of a read-only value attempted"));
                }
                let cur = pending_re_flags
                    .clone()
                    .unwrap_or_else(|| vm.get_live_hint_str("re/flags").unwrap_or_default());
                let merged = re_merge_flags(&cur, &f[1..], false);
                pending_re_flags = Some(merged.clone());
                if merged.is_empty() {
                    hint_ops.push(("re/flags", None));
                    hint_ops.push(("reflags", None));
                    h_bits &= !0x0200_0000;
                } else {
                    hint_ops.push(("re/flags", Some(merged.clone())));
                    hint_ops.push(("reflags", Some(merged)));
                    h_bits |= 0x0202_0000;
                }
                h_changed = true;
            }
            "is_regexp" | "regexp_pattern" | "optimization" | "regmust" => {
                exports.push(arg);
            }
            _ => {
                if s.starts_with('&') {
                    exports.push(arg);
                }
            }
        }
    }

    if !hint_ops.is_empty() {
        let hid = vm.get_global_hash(SymId::MAIN, h_sym);
        if vm.is_named_capture_hash(hid) {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        for (k, v) in &hint_ops {
            if v.is_some() {
                vm.check_hash_write_allowed(hid, k)?;
            } else {
                vm.check_hash_delete_allowed(hid, k)?;
            }
        }
    }
    if h_changed {
        let nv = Value::from_i64(h_bits, &mut vm.heap);
        let res = vm.set_global_scalar_checked(SymId::MAIN, h_sym, nv);
        vm.heap.release(nv);
        res?;
    }
    for (k, v) in hint_ops {
        vm.set_live_hint_str_checked(k, v.as_deref())?;
    }
    if let Some(d) = new_re_debug {
        vm.re_debug = d;
    }
    if !exports.is_empty() {
        export_symbols(vm, re_pkg, to_pkg, &exports)?;
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn re_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let h_sym = vm.interner.intern("^H");
    let h_cid = vm.ensure_global_scalar_cell(SymId::MAIN, h_sym);
    let mut h_bits = vm.get_global_scalar(SymId::MAIN, h_sym).to_i64(&vm.heap);
    let mut h_changed = false;
    let mut hint_ops: Vec<(&'static str, Option<String>)> = Vec::new();
    let mut new_re_debug: Option<bool> = None;
    let mut pending_re_flags: Option<String> = None;

    if args.len() <= 1 {
        if vm.is_readonly(h_cid) {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        hint_ops.push(("re/debug", None));
        hint_ops.push(("re/debug_mode", None));
        hint_ops.push(("re/strict", None));
        if vm.get_live_hint_str("re_strict").is_some() {
            let rv = vm.heap.alloc_str_slice("regexp");
            let res = pragma_update_warning_bits(vm, true, Some(&[rv]));
            vm.heap.release(rv);
            res?;
            hint_ops.push(("re_strict", None));
        }
        hint_ops.push(("re/flags", None));
        hint_ops.push(("reflags", None));
        new_re_debug = Some(false);
        h_bits &= !(0x0020_0000 | 0x0010_0000 | 0x0200_0000);
        h_changed = true;
    } else {
        for &arg in args.iter().skip(1) {
            let s = arg.to_perl_string(&vm.heap, &vm.interner).into_owned();
            match s.as_str() {
                "debug" | "Debug" | "debugcolor" | "Debugcolor" | "DEBUG" | "DEBUGCOLOR" => {
                    if vm.is_readonly(h_cid) {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    hint_ops.push(("re/debug", None));
                    hint_ops.push(("re/debug_mode", None));
                    new_re_debug = Some(false);
                    h_bits |= 0x0002_0000;
                    h_changed = true;
                }
                "eval" => {
                    if vm.is_readonly(h_cid) {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    h_bits &= !0x0020_0000;
                    h_changed = true;
                }
                "taint" => {
                    if vm.is_readonly(h_cid) {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    h_bits &= !0x0010_0000;
                    h_changed = true;
                }
                "strict" => {
                    if vm.is_readonly(h_cid) {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    hint_ops.push(("re/strict", None));
                    if vm.get_live_hint_str("re_strict").is_some() {
                        let rv = vm.heap.alloc_str_slice("regexp");
                        let res = pragma_update_warning_bits(vm, true, Some(&[rv]));
                        vm.heap.release(rv);
                        res?;
                        hint_ops.push(("re_strict", None));
                    }
                    h_bits |= 0x0002_0000;
                    h_changed = true;
                }
                f if f.starts_with('/') => {
                    if vm.is_readonly(h_cid) {
                        return Err(vm.err_at("Modification of a read-only value attempted"));
                    }
                    let cur = pending_re_flags
                        .clone()
                        .unwrap_or_else(|| vm.get_live_hint_str("re/flags").unwrap_or_default());
                    let merged = if f.len() == 1 {
                        String::new()
                    } else {
                        re_merge_flags(&cur, &f[1..], true)
                    };
                    pending_re_flags = Some(merged.clone());
                    if merged.is_empty() {
                        hint_ops.push(("re/flags", None));
                        hint_ops.push(("reflags", None));
                        h_bits &= !0x0200_0000;
                    } else {
                        hint_ops.push(("re/flags", Some(merged.clone())));
                        hint_ops.push(("reflags", Some(merged)));
                    }
                    h_changed = true;
                }
                _ => {}
            }
        }
    }

    if !hint_ops.is_empty() {
        let hid = vm.get_global_hash(SymId::MAIN, h_sym);
        if vm.is_named_capture_hash(hid) {
            return Err(vm.err_at("Modification of a read-only value attempted"));
        }
        for (k, v) in &hint_ops {
            if v.is_some() {
                vm.check_hash_write_allowed(hid, k)?;
            } else {
                vm.check_hash_delete_allowed(hid, k)?;
            }
        }
    }
    if h_changed {
        let nv = Value::from_i64(h_bits, &mut vm.heap);
        let res = vm.set_global_scalar_checked(SymId::MAIN, h_sym, nv);
        vm.heap.release(nv);
        res?;
    }
    for (k, v) in hint_ops {
        vm.set_live_hint_str_checked(k, v.as_deref())?;
    }
    if let Some(d) = new_re_debug {
        vm.re_debug = d;
        if !d {
            vm.re_debug_last_dyn = None;
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
fn re_regmust(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(rx) = extract_compiled_regex(vm, v) else {
        if ctx == Context::List {
            vm.list_buf.clear();
            vm.list_written = true;
        }
        return Ok(Value::UNDEF);
    };
    let mut pos = 0usize;
    let node = re_parse_alt(
        rx.pattern.as_bytes(),
        &mut pos,
        rx.flags.multiline,
        rx.flags.case_insensitive,
        0,
    );
    let anchored = node
        .exact
        .clone()
        .or_else(|| node.anchored.as_ref().map(|(_, s)| s.clone()));
    let floating = node.floating.as_ref().map(|(_, _, s)| s.clone());
    let av = anchored.map(|s| vm.heap.alloc_str(s)).unwrap_or(Value::UNDEF);
    let fv = floating.map(|s| vm.heap.alloc_str(s)).unwrap_or(Value::UNDEF);
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.push(av);
        vm.list_buf.push(fv);
        vm.list_written = true;
        return Ok(Value::from_i48_unchecked(2));
    }
    vm.heap.release(av);
    Ok(fv)
}

// =========================================================================
// attributes (get / reftype / import)
// =========================================================================

#[cold]
#[inline(never)]
fn attributes_resolve_target(vm: &Vm, v: Value) -> Option<GcId> {
    if let Some(tid) = v.as_ref_target(&vm.heap) {
        return Some(tid);
    }
    if let Some(id) = v.as_heap() {
        if matches!(
            vm.heap.get(id),
            Some(HeapObj::Closure { .. } | HeapObj::Glob(_))
        ) {
            return Some(id);
        }
    }
    None
}

#[cold]
#[inline(never)]
fn attributes_reftype_of(vm: &Vm, tid: GcId) -> &'static str {
    match vm.heap.get(tid) {
        Some(HeapObj::Closure { .. }) => "CODE",
        Some(HeapObj::Array(_)) => "ARRAY",
        Some(HeapObj::Hash(_)) => "HASH",
        Some(HeapObj::Glob(_)) => "GLOB",
        Some(HeapObj::Io(_)) => "IO",
        Some(HeapObj::Regex(_)) => "REGEXP",
        _ => "SCALAR",
    }
}

#[cold]
#[inline(never)]
fn attributes_find_mro_method(vm: &mut Vm, start_pkg: SymId, method_name: &str) -> Option<Value> {
    let msym = vm.interner.intern(method_name);
    let mro = vm.linear_isa(start_pkg);
    for cls in mro {
        if let Some(cv) = vm.find_sub_in_pkg(cls, msym) {
            return Some(cv);
        }
    }
    None
}

#[cold]
#[inline(never)]
fn attributes_has_unterminated_param(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(start) = bytes.iter().position(|&b| b == b'(') else {
        return false;
    };
    let mut depth = 0i32;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return false;
            }
        }
        i += 1;
    }
    depth != 0
}

#[cold]
#[inline(never)]
fn attributes_sub_has_lvalue(vm: &Vm, tid: GcId, reg_attrs: &[String]) -> bool {
    if reg_attrs.iter().any(|a| a == "!lvalue") {
        return false;
    }
    if reg_attrs.iter().any(|a| a == "lvalue") {
        return true;
    }
    if let Some(HeapObj::Closure { func_id, .. }) = vm.heap.get(tid) {
        if (*func_id & 0x8000_0000) == 0 {
            if let Some(sub) = vm.subs.get(*func_id as usize) {
                return sub.ops.iter().any(|op| matches!(op, Op::LoadLvalueCtx { .. }));
            }
        }
    }
    false
}

#[cold]
#[inline(never)]
fn attributes_get(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Err("Usage: attributes::get $ref\n".to_owned());
    };
    let Some(tid) = attributes_resolve_target(vm, v) else {
        return Err("Usage: attributes::get $ref\n".to_owned());
    };
    let gen = vm.heap.slot_gen(tid);
    let reg_attrs: Vec<String> = vm
        .attr_registry
        .get(&(tid.0, gen))
        .cloned()
        .unwrap_or_default();
    let mut attrs: Vec<String> = reg_attrs
        .iter()
        .filter(|a| a.as_str() != "!lvalue" && a.as_str() != "!method")
        .cloned()
        .collect();
    if !reg_attrs.iter().any(|a| a == "!method") && !attrs.iter().any(|a| a == "method") {
        if let Some(HeapObj::Closure { func_id, .. }) = vm.heap.get(tid) {
            if *func_id != u32::MAX && (*func_id & 0x8000_0000) == 0 {
                let has_func_method = vm
                    .attr_registry
                    .get(&(u32::MAX, *func_id))
                    .is_some_and(|v| v.iter().any(|a| a == "method"));
                if has_func_method {
                    attrs.push("method".to_owned());
                }
            }
        }
    }
    if attributes_sub_has_lvalue(vm, tid, &reg_attrs) && !attrs.iter().any(|a| a == "lvalue") {
        attrs.push("lvalue".to_owned());
    }
    let fetch_pkg = if let Some(blessed_pkg) = vm.heap.blessed(tid) {
        Some(blessed_pkg)
    } else if let Some(HeapObj::Closure { package, .. }) = vm.heap.get(tid) {
        Some(*package)
    } else {
        Some(vm.caller_package())
    };
    if let Some(stash_pkg) = fetch_pkg {
        let reftype = attributes_reftype_of(vm, tid);
        let fetch_name = format!("FETCH_{}_ATTRIBUTES", reftype);
        if let Some(method) = attributes_find_mro_method(vm, stash_pkg, &fetch_name) {
            let pkg_str = vm.interner.resolve(stash_pkg).to_owned();
            let pkg_val = vm.heap.alloc_str(pkg_str);
            vm.heap.retain(v);
            vm.heap.retain(method);
            let saved_list = std::mem::take(&mut vm.list_buf);
            let saved_lw = vm.list_written;
            let res = vm.call_value(method, vec![pkg_val, v], Context::List);
            let ret_items = std::mem::take(&mut vm.list_buf);
            vm.list_buf = saved_list;
            vm.list_written = saved_lw;
            let rv = res?;
            vm.heap.release(rv);
            for item in ret_items {
                if item.is_defined(&vm.heap) {
                    attrs.push(item.to_perl_string(&vm.heap, &vm.interner).into_owned());
                }
                vm.heap.release(item);
            }
        }
    }
    if ctx == Context::List {
        let count = attrs.len() as i64;
        vm.list_buf.clear();
        for a in attrs {
            vm.list_buf.push(vm.heap.alloc_str(a));
        }
        vm.list_written = true;
        return Ok(Value::from_i48_unchecked(count));
    }
    if let Some(last) = attrs.pop() {
        Ok(vm.heap.alloc_str(last))
    } else {
        Ok(Value::UNDEF)
    }
}

#[cold]
#[inline(never)]
fn attributes_import(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    if args.len() <= 1 {
        return Ok(Value::ONE);
    }
    if args.len() >= 3 {
        if let Some(tid) = attributes_resolve_target(vm, args[2]) {
            let gen = vm.heap.slot_gen(tid);
            let home_pkg_str = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
            let svref = args[2];
            let reftype = attributes_reftype_of(vm, tid);
            let cur_file = vm.current_file();
            let (file, line) = if !cur_file.is_empty() {
                (cur_file, vm.current_line())
            } else {
                vm.caller_info(0)
                    .map(|(_, f, l)| (f, l))
                    .unwrap_or_else(|| ("-".to_owned(), 0))
            };
            let wmask = effective_caller_warnings_mask(vm, 0);
            let misc_warn_on = (wmask & warn_flags::MISC) != 0 && (wmask & warn_flags::MISC_OFF) == 0;
            let proto_warn_on = (wmask & warn_flags::PROTOTYPE_OFF) == 0;

            let mut unhandled: Vec<String> = Vec::new();
            for &av in &args[3..] {
                let raw = av.to_perl_string(&vm.heap, &vm.interner).into_owned();
                let raw = raw.trim().to_owned();
                if raw.is_empty() {
                    continue;
                }
                if attributes_has_unterminated_param(&raw) {
                    return Err(format!(
                        "Unterminated attribute parameter in attribute list at {} line {}.\n",
                        file, line
                    ));
                }
                let (negated, rest) = if let Some(r) = raw.strip_prefix('-') {
                    (true, r)
                } else {
                    (false, raw.as_str())
                };
                let (name, param_opt) = if let Some(p) = rest.find('(') {
                    if rest.ends_with(')') {
                        (&rest[..p], Some(&rest[p + 1..rest.len() - 1]))
                    } else {
                        return Err(format!(
                            "Unterminated attribute parameter in attribute list at {} line {}.\n",
                            file, line
                        ));
                    }
                } else {
                    (rest, None)
                };

                if reftype == "CODE" {
                    match (name, param_opt) {
                        ("lvalue", None) => {
                            let cur_reg: Vec<String> = vm
                                .attr_registry
                                .get(&(tid.0, gen))
                                .cloned()
                                .unwrap_or_default();
                            let was_lv = attributes_sub_has_lvalue(vm, tid, &cur_reg);
                            let is_defined = match vm.heap.get(tid) {
                                Some(HeapObj::Closure { func_id, .. }) => {
                                    *func_id != u32::MAX
                                        && ((*func_id & 0x8000_0000) != 0
                                            || vm
                                                .subs
                                                .get(*func_id as usize)
                                                .is_some_and(|s| !s.ops.is_empty()))
                                }
                                _ => false,
                            };
                            if !negated {
                                if !was_lv && is_defined && misc_warn_on {
                                    vm.emit_runtime_warning(format!(
                                        "lvalue attribute applied to already-defined subroutine at {} line {}.\n",
                                        file, line
                                    ))?;
                                }
                                let entry = vm.attr_registry.entry((tid.0, gen)).or_default();
                                entry.retain(|x| x != "!lvalue");
                                if !entry.iter().any(|x| x == "lvalue") {
                                    entry.push("lvalue".to_owned());
                                }
                            } else {
                                if was_lv && is_defined && misc_warn_on {
                                    vm.emit_runtime_warning(format!(
                                        "lvalue attribute removed from already-defined subroutine at {} line {}.\n",
                                        file, line
                                    ))?;
                                }
                                let entry = vm.attr_registry.entry((tid.0, gen)).or_default();
                                entry.retain(|x| x != "lvalue");
                                if !entry.iter().any(|x| x == "!lvalue") {
                                    entry.push("!lvalue".to_owned());
                                }
                            }
                            continue;
                        }
                        ("method", None) => {
                            let named_func_id = match vm.heap.get(tid) {
                                Some(HeapObj::Closure { func_id, .. })
                                    if *func_id != u32::MAX && (*func_id & 0x8000_0000) == 0 =>
                                {
                                    vm.subs
                                        .get(*func_id as usize)
                                        .filter(|s| {
                                            s.name != SymId::EMPTY
                                                && vm.interner.resolve(s.name) != "__anon__"
                                        })
                                        .map(|_| *func_id)
                                }
                                _ => None,
                            };
                            let entry = vm.attr_registry.entry((tid.0, gen)).or_default();
                            if !negated {
                                entry.retain(|x| x != "!method");
                                if !entry.iter().any(|x| x == "method") {
                                    entry.push("method".to_owned());
                                }
                                if let Some(fid) = named_func_id {
                                    let fentry = vm.attr_registry.entry((u32::MAX, fid)).or_default();
                                    if !fentry.iter().any(|x| x == "method") {
                                        fentry.push("method".to_owned());
                                    }
                                }
                            } else {
                                entry.retain(|x| x != "method");
                                if !entry.iter().any(|x| x == "!method") {
                                    entry.push("!method".to_owned());
                                }
                            }
                            continue;
                        }
                        ("const", None) => {
                            let was_const = vm
                                .attr_registry
                                .get(&(tid.0, gen))
                                .is_some_and(|v| v.iter().any(|x| x == "const"));
                            if !negated {
                                if !was_const {
                                    let anon_info = match vm.heap.get(tid) {
                                        Some(HeapObj::Closure { func_id, upvalues, .. })
                                            if *func_id != u32::MAX
                                                && (*func_id & 0x8000_0000) == 0 =>
                                        {
                                            vm.subs.get(*func_id as usize).and_then(|s| {
                                                (s.name == SymId::EMPTY).then_some((
                                                    *func_id as usize,
                                                    upvalues.len(),
                                                    s.upvalues.len(),
                                                ))
                                            })
                                        }
                                        _ => None,
                                    };
                                    if let Some((orig_fid, have_upvals, need_upvals)) = anon_info {
                                        if let Some(sub) = vm.subs.get_mut(orig_fid) {
                                            sub.is_const_sub = true;
                                        }
                                        if have_upvals >= need_upvals {
                                            vm.heap.retain(svref);
                                            let saved_list = std::mem::take(&mut vm.list_buf);
                                            let saved_lw = vm.list_written;
                                            let res = vm.call_value(svref, Vec::new(), Context::List);
                                            let items = std::mem::take(&mut vm.list_buf);
                                            vm.list_buf = saved_list;
                                            vm.list_written = saved_lw;
                                            vm.heap.release(svref);
                                            let rv = res?;
                                            vm.heap.release(rv);
                                            let entry = match items.as_slice() {
                                                [single] => SubEntry::Constant(*single),
                                                _ => SubEntry::ConstantList(items),
                                            };
                                            let new_idx = vm.native_entries.len();
                                            vm.native_entries.push(entry);
                                            let new_fid = 0x8000_0000 | (new_idx as u32);
                                            let mut old_upvals = Vec::new();
                                            if let Some(HeapObj::Closure { func_id, upvalues, .. }) =
                                                vm.heap.get_mut(tid)
                                            {
                                                *func_id = new_fid;
                                                old_upvals = std::mem::take(upvalues).into_vec();
                                            }
                                            for uid in old_upvals {
                                                vm.heap.release_id(uid);
                                            }
                                        }
                                    } else if misc_warn_on {
                                        vm.emit_runtime_warning(format!(
                                            "Useless use of attribute \"const\" at {} line {}.\n",
                                            file, line
                                        ))?;
                                    }
                                    let entry = vm.attr_registry.entry((tid.0, gen)).or_default();
                                    if !entry.iter().any(|x| x == "const") {
                                        entry.push("const".to_owned());
                                    }
                                }
                            } else {
                                if let Some(HeapObj::Closure { func_id, .. }) = vm.heap.get(tid) {
                                    let fid = *func_id;
                                    if fid != u32::MAX && (fid & 0x8000_0000) == 0 {
                                        if let Some(sub) = vm.subs.get_mut(fid as usize) {
                                            sub.is_const_sub = false;
                                        }
                                    }
                                }
                                if let Some(entry) = vm.attr_registry.get_mut(&(tid.0, gen)) {
                                    entry.retain(|x| x != "const");
                                }
                            }
                            continue;
                        }
                        ("prototype", Some(new_proto)) if !negated => {
                            if let Some(HeapObj::Closure { func_id, .. }) = vm.heap.get(tid) {
                                let fid = *func_id;
                                if (fid & 0x8000_0000) == 0 {
                                    if let Some(sub) = vm.subs.get(fid as usize) {
                                        let old_proto = sub.proto.clone();
                                        let sub_pkg = vm.interner.resolve(sub.package).to_owned();
                                        let sub_name = vm.interner.resolve(sub.name).to_owned();
                                        let full_name = format!("{}::{}", sub_pkg, sub_name);
                                        if proto_warn_on && old_proto.as_deref() != Some(new_proto) {
                                            if let Some(ref old_s) = old_proto {
                                                vm.emit_runtime_warning(format!(
                                                    "Prototype mismatch: sub {} ({}) vs ({}) at {} line {}.\n",
                                                    full_name, old_s, new_proto, file, line
                                                ))?;
                                            }
                                        }
                                    }
                                    vm.set_sub_proto_checked(fid as usize, new_proto.to_owned())?;
                                }
                            }
                            continue;
                        }
                        _ => {
                            unhandled.push(raw);
                        }
                    }
                } else if matches!(reftype, "SCALAR" | "ARRAY" | "HASH") {
                    match (name, param_opt) {
                        ("shared", None) => {
                            if negated {
                                return Err(format!(
                                    "A variable may not be unshared at {} line {}.\n",
                                    file, line
                                ));
                            }
                            if vm.has_inc("threads/shared.pm") {
                                ensure_shared_proxy_packages(vm);
                                let _ = share_gc_id(vm, tid, false)?;
                            }
                            let entry = vm.attr_registry.entry((tid.0, gen)).or_default();
                            if !entry.iter().any(|x| x == "shared") {
                                entry.push("shared".to_owned());
                            }
                            continue;
                        }
                        _ => {
                            unhandled.push(raw);
                        }
                    }
                } else {
                    unhandled.push(raw);
                }
            }

            if !unhandled.is_empty() {
                let modify_name = format!("MODIFY_{}_ATTRIBUTES", reftype);
                let mut had_handler = false;
                let bad: Vec<String> = if !home_pkg_str.is_empty() {
                    let start_pkg = vm.interner.intern(&home_pkg_str);
                    let mut dispatch_pkg = start_pkg;
                    let mut method_opt = attributes_find_mro_method(vm, start_pkg, &modify_name);
                    if method_opt.is_none() && reftype == "CODE" {
                        if let Some(HeapObj::Closure { package, func_id, .. }) = vm.heap.get(tid) {
                            let cv_pkg = if (*func_id & 0x8000_0000) == 0 && *func_id != u32::MAX {
                                vm.subs
                                    .get(*func_id as usize)
                                    .map(|s| s.package)
                                    .unwrap_or(*package)
                            } else {
                                *package
                            };
                            if cv_pkg != start_pkg {
                                if let Some(m) = attributes_find_mro_method(vm, cv_pkg, &modify_name) {
                                    dispatch_pkg = cv_pkg;
                                    method_opt = Some(m);
                                }
                            }
                        }
                    }
                    if let Some(method) = method_opt {
                        had_handler = true;
                        let pkg_val = vm.heap.alloc_str(vm.interner.resolve(dispatch_pkg).to_owned());
                        vm.heap.retain(svref);
                        vm.heap.retain(method);
                        let mut call_args = Vec::with_capacity(unhandled.len() + 2);
                        call_args.push(pkg_val);
                        call_args.push(svref);
                        for u in &unhandled {
                            call_args.push(vm.heap.alloc_str(u.clone()));
                        }
                        let saved_list = std::mem::take(&mut vm.list_buf);
                        let saved_lw = vm.list_written;
                        let res = vm.call_value(method, call_args, Context::List);
                        let ret_items = std::mem::take(&mut vm.list_buf);
                        vm.list_buf = saved_list;
                        vm.list_written = saved_lw;
                        let rv = res?;
                        vm.heap.release(rv);
                        let mut out = Vec::new();
                        for item in ret_items {
                            if item.is_defined(&vm.heap) {
                                let s = item.to_perl_string(&vm.heap, &vm.interner).into_owned();
                                if !s.is_empty() {
                                    out.push(s);
                                }
                            }
                            vm.heap.release(item);
                        }
                        out
                    } else {
                        unhandled.clone()
                    }
                } else {
                    unhandled.clone()
                };
                if had_handler && bad.is_empty() {
                    let reserved_wb_off = vm
                        .current_frame_hint_str("__perlrs_warn_bits")
                        .or_else(|| vm.get_live_hint_str("__perlrs_warn_bits"))
                        .is_some_and(|wb| {
                            // In Perl 5.34.1 warnings.pm, 'reserved' is bit offset 74 (byte 9, bit 2 = 0x04).
                            let b9 = wb.chars().nth(9).map(|c| c as u8).unwrap_or(0);
                            !wb.is_empty() && (b9 & 0x04) == 0
                        });
                    let reserved_warn_on = (wmask & warn_flags::SYNTAX) != 0
                        && !reserved_wb_off
                        && vm.current_frame_hint_str("__perlrs_no_warn_reserved").is_none()
                        && vm.get_live_hint_str("__perlrs_no_warn_reserved").is_none();
                    if reserved_warn_on {
                        let clash: Vec<&str> = unhandled
                            .iter()
                            .filter_map(|a| {
                                let name_part = a.split('(').next().unwrap_or(a.as_str());
                                if !name_part.is_empty()
                                    && name_part.chars().all(|c| c.is_lowercase())
                                {
                                    Some(name_part)
                                } else {
                                    None
                                }
                            })
                            .collect();
                        if !clash.is_empty() {
                            let s = if clash.len() == 1 { "" } else { "s" };
                            vm.emit_runtime_warning(format!(
                                "{} package attribute{} may clash with future reserved word{}: {} at {} line {}.\n",
                                reftype,
                                s,
                                s,
                                clash.join(" : "),
                                file,
                                line
                            ))?;
                        }
                    }
                }
                if !bad.is_empty() {
                    let msg = if bad.len() == 1 {
                        format!(
                            "Invalid {} attribute: {} at {} line {}.\n",
                            reftype, bad[0], file, line
                        )
                    } else {
                        format!(
                            "Invalid {} attributes: {} at {} line {}.\n",
                            reftype,
                            bad.join(" : "),
                            file,
                            line
                        )
                    };
                    return Err(msg);
                }
            }
            return Ok(Value::ONE);
        }
    }
    exporter_import(vm, args, ctx)
}

// =========================================================================
// re::regexp_pattern & re::optimization
// =========================================================================

#[cold]
#[inline(never)]
fn extract_compiled_regex(vm: &Vm, v: Value) -> Option<std::rc::Rc<crate::regex_engine::CompiledRegex>> {
    if let Some(tid) = v.as_ref_target(&vm.heap) {
        if let Some(HeapObj::Regex(rx)) = vm.heap.get(tid) {
            return Some(rx.clone());
        }
    }
    if let Some(id) = v.as_heap() {
        if let Some(HeapObj::Regex(rx)) = vm.heap.get(id) {
            return Some(rx.clone());
        }
    }
    None
}

#[cold]
#[inline(never)]
fn re_regexp_pattern(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(rx) = extract_compiled_regex(vm, v) else {
        if ctx == Context::List {
            vm.list_buf.clear();
            vm.list_written = true;
        }
        return Ok(Value::UNDEF);
    };
    let mut mods = String::new();
    if rx.flags.case_insensitive { mods.push('i'); }
    if rx.flags.multiline { mods.push('m'); }
    if rx.flags.singleline { mods.push('s'); }
    if rx.flags.extended { mods.push('x'); }
    if rx.flags.preserve_match { mods.push('p'); }
    let disp_pat = rx.display_pattern().into_owned();
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.push(vm.heap.alloc_str(disp_pat));
        vm.list_buf.push(vm.heap.alloc_str(mods));
        vm.list_written = true;
        return Ok(Value::from_i48_unchecked(2));
    }
    Ok(vm.heap.alloc_str(format!("(?^{}:{})", mods, disp_pat)))
}

#[derive(Clone)]
struct ReOptNode {
    min_len: usize,
    max_len: Option<usize>,
    /// Exact single literal matched by this node (if deterministic literal)
    exact: Option<String>,
    /// Fixed-offset substring from node start: (offset, lit)
    anchored: Option<(usize, String)>,
    /// Floating substring: (min_off, max_off, lit)
    floating: Option<(usize, Option<usize>, String)>,
    /// Starting char class description (e.g. "ANYOF[ab]")
    stclass: Option<String>,
    has_capture: bool,
    anchor_sbol: bool,
    anchor_mbol: bool,
    anchor_gpos: bool,
    /// Minimum length of the returned match (differs from min_len for lookaheads)
    min_len_ret: usize,
}

impl ReOptNode {
    #[cold]
    #[inline(never)]
    fn empty() -> Self {
        Self {
            min_len: 0,
            max_len: Some(0),
            exact: Some(String::new()),
            anchored: None,
            floating: None,
            stclass: None,
            has_capture: false,
            anchor_sbol: false,
            anchor_mbol: false,
            anchor_gpos: false,
            min_len_ret: 0,
        }
    }
}

#[cold]
#[inline(never)]
fn common_prefix(a: &str, b: &str) -> String {
    a.chars()
        .zip(b.chars())
        .take_while(|(ca, cb)| ca == cb)
        .map(|(ca, _)| ca)
        .collect()
}

#[cold]
#[inline(never)]
fn common_suffix(a: &str, b: &str) -> String {
    let mut rev: Vec<char> = a
        .chars()
        .rev()
        .zip(b.chars().rev())
        .take_while(|(ca, cb)| ca == cb)
        .map(|(ca, _)| ca)
        .collect();
    rev.reverse();
    rev.into_iter().collect()
}

#[cold]
#[inline(never)]
fn re_parse_quant(bytes: &[u8], pos: &mut usize) -> Option<(usize, Option<usize>)> {
    if *pos >= bytes.len() {
        return None;
    }
    let q = match bytes[*pos] {
        b'?' => { *pos += 1; (0, Some(1)) }
        b'*' => { *pos += 1; (0, None) }
        b'+' => { *pos += 1; (1, None) }
        b'{' => {
            let save = *pos;
            *pos += 1;
            let start = *pos;
            while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
                *pos += 1;
            }
            if *pos == start {
                *pos = save;
                return None;
            }
            let min_n: usize = std::str::from_utf8(&bytes[start..*pos]).ok()?.parse().ok()?;
            if *pos < bytes.len() && bytes[*pos] == b'}' {
                *pos += 1;
                (min_n, Some(min_n))
            } else if *pos < bytes.len() && bytes[*pos] == b',' {
                *pos += 1;
                let s2 = *pos;
                while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
                    *pos += 1;
                }
                if *pos < bytes.len() && bytes[*pos] == b'}' {
                    let max_n = if *pos == s2 {
                        None
                    } else {
                        Some(std::str::from_utf8(&bytes[s2..*pos]).ok()?.parse().ok()?)
                    };
                    *pos += 1;
                    (min_n, max_n)
                } else {
                    *pos = save;
                    return None;
                }
            } else {
                *pos = save;
                return None;
            }
        }
        _ => return None,
    };
    // Optional non-greedy `?` or possessive `+`
    if *pos < bytes.len() && matches!(bytes[*pos], b'?' | b'+') {
        *pos += 1;
    }
    Some(q)
}

const MAX_RE_OPT_PARSE_DEPTH: usize = 128;

#[cold]
#[inline(never)]
fn re_parse_alt(bytes: &[u8], pos: &mut usize, multiline: bool, icase: bool, depth: usize) -> ReOptNode {
    if depth >= MAX_RE_OPT_PARSE_DEPTH {
        *pos = bytes.len();
        return ReOptNode::empty();
    }
    let mut branches = Vec::new();
    branches.push(re_parse_seq(bytes, pos, multiline, icase, depth + 1));
    while *pos < bytes.len() && bytes[*pos] == b'|' {
        *pos += 1;
        branches.push(re_parse_seq(bytes, pos, multiline, icase, depth + 1));
    }
    if branches.len() == 1 {
        if let Some(single) = branches.pop() {
            return single;
        }
    }
    let min_len = branches.iter().map(|b| b.min_len).min().unwrap_or(0);
    let min_len_ret = branches.iter().map(|b| b.min_len_ret).min().unwrap_or(0);
    let max_len = branches
        .iter()
        .try_fold(0usize, |acc, b| b.max_len.map(|m| acc.max(m)));
    let has_capture = branches.iter().any(|b| b.has_capture);
    let all_exact = branches.iter().all(|b| b.exact.is_some());
    let mut exact: Option<String> = None;
    let mut anchored: Option<(usize, String)> = None;
    let mut floating: Option<(usize, Option<usize>, String)> = None;
    let mut stclass: Option<String> = None;

    if all_exact {
        if let Some(first) = branches.first().and_then(|b| b.exact.as_ref()) {
            if branches.iter().all(|b| b.exact.as_deref() == Some(first.as_str())) {
                exact = Some(first.clone());
                if !first.is_empty() {
                    anchored = Some((0, first.clone()));
                }
            } else {
                // Common prefix -> anchored at 0
                let mut pfx = first.clone();
                for b in &branches[1..] {
                    if let Some(ex) = b.exact.as_deref() {
                        pfx = common_prefix(&pfx, ex);
                    }
                }
                if !pfx.is_empty() {
                    anchored = Some((0, pfx));
                } else {
                    // Check common aligned substring or common suffix
                    let min_ch = branches
                        .iter()
                        .filter_map(|b| b.exact.as_deref())
                        .map(|s| s.chars().count())
                        .min()
                        .unwrap_or(0);
                    // First char class if all branches start with single distinct chars
                    let mut first_chars: Vec<char> = Vec::new();
                    for b in &branches {
                        if let Some(ch) = b.exact.as_deref().and_then(|s| s.chars().next()) {
                            if !first_chars.contains(&ch) {
                                first_chars.push(ch);
                            }
                        }
                    }
                    if !first_chars.is_empty() {
                        first_chars.sort_unstable();
                        let cls: String = first_chars.into_iter().collect();
                        stclass = Some(format!("ANYOF[{}]", cls));
                    }
                    // Check fixed-offset common substring (e.g. acde|bcde -> offset 1, "cde")
                    let mut best_off = 0usize;
                    let mut best_sub = String::new();
                    let first_chars_v: Vec<char> = first.chars().collect();
                    for off in 0..min_ch {
                        let mut len = 0usize;
                        while off + len < min_ch {
                            let ch = first_chars_v[off + len];
                            if branches
                                .iter()
                                .skip(1)
                                .all(|b| b.exact.as_deref().and_then(|s| s.chars().nth(off + len)) == Some(ch))
                            {
                                len += 1;
                            } else {
                                break;
                            }
                        }
                        if len > best_sub.len() {
                            best_off = off;
                            best_sub = first_chars_v[off..off + len].iter().collect();
                        }
                    }
                    if !best_sub.is_empty() {
                        anchored = Some((best_off, best_sub));
                    } else {
                        // Common suffix -> floating
                        let mut sfx = first.clone();
                        for b in &branches[1..] {
                            if let Some(ex) = b.exact.as_deref() {
                                sfx = common_suffix(&sfx, ex);
                            }
                        }
                        if !sfx.is_empty() {
                            let sfx_len = sfx.chars().count();
                            let fmin = min_len.saturating_sub(sfx_len);
                            let fmax = max_len.map(|m| m.saturating_sub(sfx_len));
                            floating = Some((fmin, fmax, sfx));
                        }
                    }
                }
            }
        }
    }

    ReOptNode {
        min_len,
        max_len,
        exact,
        anchored,
        floating,
        stclass,
        has_capture,
        anchor_sbol: branches.iter().all(|b| b.anchor_sbol),
        anchor_mbol: branches.iter().all(|b| b.anchor_mbol),
        anchor_gpos: branches.iter().all(|b| b.anchor_gpos),
        min_len_ret,
    }
}

#[cold]
#[inline(never)]
fn re_parse_seq(bytes: &[u8], pos: &mut usize, multiline: bool, icase: bool, depth: usize) -> ReOptNode {
    if depth >= MAX_RE_OPT_PARSE_DEPTH {
        *pos = bytes.len();
        return ReOptNode::empty();
    }
    let mut items: Vec<ReOptNode> = Vec::new();
    while *pos < bytes.len() && bytes[*pos] != b')' && bytes[*pos] != b'|' {
        let atom = re_parse_atom(bytes, pos, multiline, icase, depth + 1);
        let node = if let Some((qmin, qmax)) = re_parse_quant(bytes, pos) {
            re_apply_quant(atom, qmin, qmax)
        } else {
            atom
        };
        items.push(node);
    }
    if items.is_empty() {
        return ReOptNode::empty();
    }
    if items.len() == 1 {
        if let Some(single) = items.pop() {
            return single;
        }
    }
    let mut cur_min = 0usize;
    let mut cur_max: Option<usize> = Some(0);
    let mut cur_min_ret = 0usize;
    let mut has_capture = false;
    let mut all_exact = true;
    let mut exact_buf = String::new();
    let mut exact_run = String::new();
    let mut exact_run_min = 0usize;
    let mut exact_run_max: Option<usize> = Some(0);
    let mut best_anchored: Option<(usize, String)> = None;
    let mut best_floating: Option<(usize, Option<usize>, String)> = None;
    let mut stclass: Option<String> = None;
    let mut anchor_sbol = false;
    let mut anchor_mbol = false;
    let mut anchor_gpos = false;

    let flush_run = |run: &mut String,
                     run_min: usize,
                     run_max: Option<usize>,
                     best_a: &mut Option<(usize, String)>,
                     best_f: &mut Option<(usize, Option<usize>, String)>| {
        if run.is_empty() {
            return;
        }
        let s = std::mem::take(run);
        if run_max == Some(run_min) {
            let take = best_a.as_ref().map(|(_, p)| s.len() > p.len()).unwrap_or(true);
            if take {
                *best_a = Some((run_min, s));
            }
        } else {
            let take = best_f.as_ref().map(|(_, _, p)| s.len() > p.len()).unwrap_or(true);
            if take {
                *best_f = Some((run_min, run_max, s));
            }
        }
    };

    for (idx, it) in items.into_iter().enumerate() {
        if idx == 0 {
            anchor_sbol = it.anchor_sbol;
            anchor_mbol = it.anchor_mbol;
            anchor_gpos = it.anchor_gpos;
            if it.stclass.is_some() {
                stclass = it.stclass.clone();
            }
        }
        has_capture |= it.has_capture;
        if let Some(ref ex) = it.exact {
            if exact_run.is_empty() {
                exact_run_min = cur_min;
                exact_run_max = cur_max;
            }
            exact_run.push_str(ex);
            if all_exact {
                exact_buf.push_str(ex);
            }
        } else {
            all_exact = false;
            // Check if this item's anchored prefix extends our current exact_run (e.g. `a` + `(b){2,3}` -> `abb`)
            if let Some((aoff, ref alit)) = it.anchored {
                if aoff == 0 && !exact_run.is_empty() {
                    let mut combined = exact_run.clone();
                    combined.push_str(alit);
                    if exact_run_max == Some(exact_run_min) {
                        let take = best_anchored.as_ref().map(|(_, p)| combined.len() > p.len()).unwrap_or(true);
                        if take {
                            best_anchored = Some((exact_run_min, combined));
                        }
                    } else {
                        let take = best_floating.as_ref().map(|(_, _, p)| combined.len() > p.len()).unwrap_or(true);
                        if take {
                            best_floating = Some((exact_run_min, exact_run_max, combined));
                        }
                    }
                    exact_run.clear();
                } else {
                    flush_run(&mut exact_run, exact_run_min, exact_run_max, &mut best_anchored, &mut best_floating);
                    if cur_max == Some(cur_min) {
                        let take = best_anchored.as_ref().map(|(_, p)| alit.len() > p.len()).unwrap_or(true);
                        if take {
                            best_anchored = Some((cur_min + aoff, alit.clone()));
                        }
                    } else {
                        let fmin = cur_min + aoff;
                        let fmax = cur_max.map(|m| m + aoff);
                        let take = best_floating.as_ref().map(|(_, _, p)| alit.len() > p.len()).unwrap_or(true);
                        if take {
                            best_floating = Some((fmin, fmax, alit.clone()));
                        }
                    }
                }
            } else {
                flush_run(&mut exact_run, exact_run_min, exact_run_max, &mut best_anchored, &mut best_floating);
            }
            if let Some((foff_min, foff_max, ref flit)) = it.floating {
                let fmin = cur_min + foff_min;
                let fmax = match (cur_max, foff_max) {
                    (Some(a), Some(b)) => Some(a + b),
                    _ => None,
                };
                // Also start exact_run with this floating tail so following literals (like `c` in `a(b){2,3}c`) append to it!
                if it.min_len > 0 && foff_min + flit.chars().count() == it.min_len {
                    exact_run = flit.clone();
                    exact_run_min = fmin;
                    exact_run_max = fmax;
                } else {
                    let take = best_floating.as_ref().map(|(_, _, p)| flit.len() > p.len()).unwrap_or(true);
                    if take {
                        best_floating = Some((fmin, fmax, flit.clone()));
                    }
                }
            }
        }
        cur_min += it.min_len;
        cur_min_ret += it.min_len_ret;
        cur_max = match (cur_max, it.max_len) {
            (Some(a), Some(b)) => Some(a + b),
            _ => None,
        };
    }
    flush_run(&mut exact_run, exact_run_min, exact_run_max, &mut best_anchored, &mut best_floating);

    ReOptNode {
        min_len: cur_min,
        max_len: cur_max,
        exact: if all_exact { Some(exact_buf) } else { None },
        anchored: best_anchored,
        floating: best_floating,
        stclass,
        has_capture,
        anchor_sbol,
        anchor_mbol,
        anchor_gpos,
        min_len_ret: cur_min_ret,
    }
}

#[cold]
#[inline(never)]
fn re_apply_quant(atom: ReOptNode, qmin: usize, qmax: Option<usize>) -> ReOptNode {
    if qmin == 1 && qmax == Some(1) {
        return atom;
    }
    let max_str_bytes: usize = 64 * 1024;
    let safe_repeat = |s: &str, n: usize| -> Option<String> {
        let total = s.len().checked_mul(n)?;
        if total > max_str_bytes {
            return None;
        }
        let mut buf = String::new();
        buf.try_reserve(total).ok()?;
        for _ in 0..n {
            buf.push_str(s);
        }
        Some(buf)
    };
    let min_len = atom.min_len.saturating_mul(qmin);
    let min_len_ret = atom.min_len_ret.saturating_mul(qmin);
    let max_len = match (atom.max_len, qmax) {
        (Some(a), Some(b)) => Some(a.saturating_mul(b)),
        _ => None,
    };
    if let Some(ref ex) = atom.exact {
        if qmax == Some(qmin) {
            if let Some(rep) = safe_repeat(ex, qmin) {
                return ReOptNode {
                    min_len,
                    max_len,
                    exact: Some(rep.clone()),
                    anchored: if rep.is_empty() { None } else { Some((0, rep)) },
                    floating: None,
                    stclass: None,
                    has_capture: atom.has_capture,
                    anchor_sbol: false,
                    anchor_mbol: false,
                    anchor_gpos: false,
                    min_len_ret,
                };
            }
        }
        if qmin >= 1 && !ex.is_empty() {
            if let Some(rep) = safe_repeat(ex, qmin) {
                let flt_min = 0;
                let flt_max = qmax.map(|qm| qm.saturating_sub(qmin).saturating_mul(ex.chars().count()));
                return ReOptNode {
                    min_len,
                    max_len,
                    exact: None,
                    anchored: Some((0, rep.clone())),
                    floating: Some((flt_min, flt_max, rep)),
                    stclass: None,
                    has_capture: atom.has_capture,
                    anchor_sbol: false,
                    anchor_mbol: false,
                    anchor_gpos: false,
                    min_len_ret,
                };
            }
        }
    }
    // Non-exact atom repeated `qmin` times (e.g. `(b|bb){2}`)
    let anchored = if qmin >= 1 {
        atom.anchored.as_ref().and_then(|(off, lit)| {
            if *off == 0 && qmin > 1 {
                safe_repeat(lit, qmin).map(|rep| (0, rep))
            } else {
                Some((*off, lit.clone()))
            }
        })
    } else {
        None
    };
    let floating = if qmin >= 1 {
        atom.anchored.as_ref().and_then(|(off, lit)| {
            if *off == 0 && qmin >= 2 && atom.max_len != Some(atom.min_len) {
                safe_repeat(lit, qmin).map(|rep| {
                    (0, max_len.map(|m| m.saturating_sub(lit.len().saturating_mul(qmin))), rep)
                })
            } else {
                None
            }
        })
    } else {
        None
    };
    ReOptNode {
        min_len,
        max_len,
        exact: if qmin == 0 && qmax == Some(0) { Some(String::new()) } else { None },
        anchored,
        floating,
        stclass: if qmin >= 1 { atom.stclass } else { None },
        has_capture: atom.has_capture,
        anchor_sbol: false,
        anchor_mbol: false,
        anchor_gpos: false,
        min_len_ret,
    }
}

#[cold]
#[inline(never)]
fn re_parse_atom(bytes: &[u8], pos: &mut usize, multiline: bool, icase: bool, depth: usize) -> ReOptNode {
    if *pos >= bytes.len() || depth >= MAX_RE_OPT_PARSE_DEPTH {
        if depth >= MAX_RE_OPT_PARSE_DEPTH {
            *pos = bytes.len();
        }
        return ReOptNode::empty();
    }
    match bytes[*pos] {
        b'^' => {
            *pos += 1;
            let mut n = ReOptNode::empty();
            if multiline { n.anchor_mbol = true; } else { n.anchor_sbol = true; }
            n
        }
        b'$' => {
            *pos += 1;
            ReOptNode::empty()
        }
        b'.' => {
            *pos += 1;
            ReOptNode {
                min_len: 1,
                max_len: Some(1),
                exact: None,
                anchored: None,
                floating: None,
                stclass: None,
                has_capture: false,
                anchor_sbol: false,
                anchor_mbol: false,
                anchor_gpos: false,
                min_len_ret: 1,
            }
        }
        b'[' => {
            *pos += 1;
            let start = *pos;
            if *pos < bytes.len() && bytes[*pos] == b'^' { *pos += 1; }
            if *pos < bytes.len() && bytes[*pos] == b']' { *pos += 1; }
            while *pos < bytes.len() && bytes[*pos] != b']' {
                if bytes[*pos] == b'\\' && *pos + 1 < bytes.len() {
                    *pos += 2;
                } else {
                    *pos += 1;
                }
            }
            let inner = std::str::from_utf8(&bytes[start..*pos]).unwrap_or("");
            if *pos < bytes.len() { *pos += 1; }
            // Single literal char in class like `[a]`
            let exact = if inner.len() == 1 && !icase {
                Some(inner.to_owned())
            } else {
                None
            };
            ReOptNode {
                min_len: 1,
                max_len: Some(1),
                exact: exact.clone(),
                anchored: exact.map(|s| (0, s)),
                floating: None,
                stclass: None,
                has_capture: false,
                anchor_sbol: false,
                anchor_mbol: false,
                anchor_gpos: false,
                min_len_ret: 1,
            }
        }
        b'(' => {
            *pos += 1;
            if *pos < bytes.len() && bytes[*pos] == b'?' {
                *pos += 1;
                if *pos < bytes.len() && bytes[*pos] == b':' {
                    *pos += 1;
                    let n = re_parse_alt(bytes, pos, multiline, icase, depth + 1);
                    if *pos < bytes.len() && bytes[*pos] == b')' { *pos += 1; }
                    return n;
                }
                if *pos < bytes.len() && bytes[*pos] == b'=' {
                    // Positive lookahead `(?=...)`: minlenret = 0, minlen = 0 (Perl5 currently sets minlen=0)
                    *pos += 1;
                    let inner = re_parse_alt(bytes, pos, multiline, icase, depth + 1);
                    if *pos < bytes.len() && bytes[*pos] == b')' { *pos += 1; }
                    return ReOptNode {
                        min_len: 0,
                        max_len: Some(0),
                        exact: None,
                        anchored: inner.anchored,
                        floating: inner.floating,
                        stclass: inner.stclass,
                        has_capture: inner.has_capture,
                        anchor_sbol: false,
                        anchor_mbol: false,
                        anchor_gpos: false,
                        min_len_ret: 0,
                    };
                }
                if *pos < bytes.len() && matches!(bytes[*pos], b'!' | b'<') {
                    // Negative lookahead / lookbehind
                    if bytes[*pos] == b'<' && *pos + 1 < bytes.len() { *pos += 2; } else { *pos += 1; }
                    let _ = re_parse_alt(bytes, pos, multiline, icase, depth + 1);
                    if *pos < bytes.len() && bytes[*pos] == b')' { *pos += 1; }
                    return ReOptNode::empty();
                }
                // Flag group `(?flags:...)` or `(?^flags:...)` or inline `(?i)`
                let mut sub_m = multiline;
                let mut sub_i = icase;
                let mut neg = false;
                while *pos < bytes.len() && !matches!(bytes[*pos], b':' | b')') {
                    match bytes[*pos] {
                        b'^' => { sub_m = false; sub_i = false; neg = false; }
                        b'-' => { neg = true; }
                        b'm' => { sub_m = !neg; }
                        b'i' => { sub_i = !neg; }
                        _ => {}
                    }
                    *pos += 1;
                }
                if *pos < bytes.len() && bytes[*pos] == b':' {
                    *pos += 1;
                    let n = re_parse_alt(bytes, pos, sub_m, sub_i, depth + 1);
                    if *pos < bytes.len() && bytes[*pos] == b')' { *pos += 1; }
                    return n;
                }
                if *pos < bytes.len() && bytes[*pos] == b')' { *pos += 1; }
                return ReOptNode::empty();
            }
            let mut n = re_parse_alt(bytes, pos, multiline, icase, depth + 1);
            if *pos < bytes.len() && bytes[*pos] == b')' { *pos += 1; }
            n.has_capture = true;
            n
        }
        b'\\' => {
            *pos += 1;
            if *pos >= bytes.len() {
                return ReOptNode::empty();
            }
            let ch = bytes[*pos];
            *pos += 1;
            match ch {
                b'G' => {
                    let mut n = ReOptNode::empty();
                    n.anchor_gpos = true;
                    n
                }
                b'A' | b'z' | b'Z' | b'b' | b'B' => ReOptNode::empty(),
                b'd' | b'D' | b'w' | b'W' | b's' | b'S' | b'h' | b'H' | b'v' | b'V' => ReOptNode {
                    min_len: 1,
                    max_len: Some(1),
                    exact: None,
                    anchored: None,
                    floating: None,
                    stclass: None,
                    has_capture: false,
                    anchor_sbol: false,
                    anchor_mbol: false,
                    anchor_gpos: false,
                    min_len_ret: 1,
                },
                _ => {
                    let c = match ch {
                        b'n' => '\n',
                        b't' => '\t',
                        b'r' => '\r',
                        _ => ch as char,
                    };
                    let s = c.to_string();
                    ReOptNode {
                        min_len: 1,
                        max_len: Some(1),
                        exact: if icase && c.is_ascii_alphabetic() { None } else { Some(s.clone()) },
                        anchored: if icase && c.is_ascii_alphabetic() { None } else { Some((0, s)) },
                        floating: None,
                        stclass: None,
                        has_capture: false,
                            anchor_sbol: false,
                        anchor_mbol: false,
                        anchor_gpos: false,
                        min_len_ret: 1,
                    }
                }
            }
        }
        _ => {
            let s_rem = std::str::from_utf8(&bytes[*pos..]).unwrap_or("");
            let ch = s_rem.chars().next().unwrap_or('\0');
            *pos += ch.len_utf8();
            let s = ch.to_string();
            let exact = if icase && ch.is_alphabetic() { None } else { Some(s.clone()) };
            ReOptNode {
                min_len: 1,
                max_len: Some(1),
                exact: exact.clone(),
                anchored: exact.map(|v| (0, v)),
                floating: None,
                stclass: None,
                has_capture: false,
                anchor_sbol: false,
                anchor_mbol: false,
                anchor_gpos: false,
                min_len_ret: 1,
            }
        }
    }
}

#[cold]
#[inline(never)]
fn re_optimization(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(rx) = extract_compiled_regex(vm, v) else {
        return Ok(Value::UNDEF);
    };
    let mut pos = 0usize;
    let node = re_parse_alt(rx.pattern.as_bytes(), &mut pos, rx.flags.multiline, rx.flags.case_insensitive, 0);
    let mut map = PerlHash::new();

    map.insert("minlen".to_owned(), Value::from_i48_unchecked(node.min_len as i64));
    map.insert("minlenret".to_owned(), Value::from_i48_unchecked(node.min_len_ret as i64));

    let mut has_anchored = false;
    let mut anchored_len = 0usize;
    if let Some((aoff, ref astr)) = node.anchored {
        if !astr.is_empty() {
            has_anchored = true;
            anchored_len = astr.len();
            let key = if astr.is_ascii() { "anchored" } else { "anchored utf8" };
            let sv = vm.heap.alloc_str(astr.clone());
            map.insert(key.to_owned(), sv);
            map.insert("anchored min offset".to_owned(), Value::from_i48_unchecked(aoff as i64));
            map.insert("anchored max offset".to_owned(), Value::from_i48_unchecked(aoff as i64));
        }
    }

    let mut has_floating = false;
    let mut floating_len = 0usize;
    if let Some((fmin, fmax, ref fstr)) = node.floating {
        if !fstr.is_empty() {
            has_floating = true;
            floating_len = fstr.len();
            let key = if fstr.is_ascii() { "floating" } else { "floating utf8" };
            let sv = vm.heap.alloc_str(fstr.clone());
            map.insert(key.to_owned(), sv);
            map.insert("floating min offset".to_owned(), Value::from_i48_unchecked(fmin as i64));
            if let Some(mx) = fmax {
                map.insert("floating max offset".to_owned(), Value::from_i48_unchecked(mx as i64));
            }
        }
    }

    let checking = if has_floating && (!has_anchored || floating_len >= anchored_len) {
        "floating"
    } else if has_anchored {
        "anchored"
    } else {
        "none"
    };
    let chk_v = vm.heap.alloc_str(checking.to_owned());
    map.insert("checking".to_owned(), chk_v);

    let isall = node.exact.as_ref().is_some_and(|e| !e.is_empty())
        && !node.has_capture
        && !node.anchor_sbol
        && !node.anchor_mbol
        && !node.anchor_gpos;
    map.insert("isall".to_owned(), if isall { Value::ONE } else { Value::ZERO });
    map.insert("noscan".to_owned(), Value::ZERO);
    map.insert("skip".to_owned(), Value::ZERO);
    map.insert("implicit".to_owned(), Value::ZERO);
    map.insert("anchor SBOL".to_owned(), if node.anchor_sbol { Value::ONE } else { Value::ZERO });
    map.insert("anchor MBOL".to_owned(), if node.anchor_mbol { Value::ONE } else { Value::ZERO });
    map.insert("anchor GPOS".to_owned(), if node.anchor_gpos { Value::ONE } else { Value::ZERO });
    map.insert("gofs".to_owned(), Value::ZERO);
    if let Some(st) = node.stclass {
        let sv = vm.heap.alloc_str(st);
        map.insert("stclass".to_owned(), sv);
    }

    let hid = vm.heap.alloc_hash_from(map);
    let href = vm.heap.alloc_ref(hid);
    vm.heap.release_id(hid);
    Ok(href)
}

#[cfg(test)]
mod gap04_tests {
    use super::*;

    #[test]
    fn inc_is_default_respects_modified_inc_of_len_le_1() {
        ensure_hooks();
        let (out, code, _) = crate::eval_capture(
            r#"
            @INC = (sub { return undef; });
            my $called = 0;
            @INC = (sub { $called++; return undef; });
            eval { require strict; };
            print "called=$called";
            "#,
        )
        .expect("eval_capture");
        assert_eq!(code, 0);
        assert_eq!(out, "called=1");
    }

    #[test]
    fn user_prop_registry_dedup_nonblocking_and_timeout() {
        let reg = Arc::new(UserPropRegistry::new());
        let gid = NEXT_THREAD_GROUP_ID.fetch_add(1, Ordering::Relaxed);
        let calls = Arc::new(PortableAtomicU64::new(0));

        // 1. Concurrent deduplication: 4 threads racing on same prop compute only once.
        let mut handles = Vec::new();
        for _ in 0..4 {
            let calls_c = Arc::clone(&calls);
            let reg_c = Arc::clone(&reg);
            handles.push(std::thread::spawn(move || {
                reg_c.resolve_or_compute_with_timeout(
                    gid,
                    "main::IsA",
                    "main::IsA",
                    "\\p{main::IsA}",
                    false,
                    Duration::from_secs(2),
                    || {
                        calls_c.fetch_add(1, Ordering::SeqCst);
                        std::thread::sleep(Duration::from_millis(30));
                        Ok("0041\n".to_owned())
                    },
                )
            }));
        }
        for h in handles {
            assert_eq!(h.join().unwrap().unwrap(), "0041\n");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // 2. Disjoint prop (`InQuick`) is NOT blocked by slow prop (`InLongSleep`).
        let started = Arc::new((Mutex::new(false), Condvar::new()));
        let started_c = Arc::clone(&started);
        let reg_slow = Arc::clone(&reg);
        let slow = std::thread::spawn(move || {
            reg_slow.resolve_or_compute_with_timeout(
                gid,
                "main::InLongSleep",
                "InLongSleep",
                "\\p{InLongSleep}",
                false,
                Duration::from_secs(2),
                || {
                    {
                        let mut g = started_c.0.lock().unwrap();
                        *g = true;
                        started_c.1.notify_all();
                    }
                    std::thread::sleep(Duration::from_millis(250));
                    Ok("0042\n".to_owned())
                },
            )
        });
        {
            let mut g = started.0.lock().unwrap();
            while !*g {
                g = started.1.wait(g).unwrap();
            }
        }
        let t0 = Instant::now();
        let quick = reg
            .resolve_or_compute_with_timeout(
                gid,
                "main::InQuick",
                "InQuick",
                "\\p{InQuick}",
                false,
                Duration::from_secs(2),
                || Ok("0043\n".to_owned()),
            )
            .unwrap();
        assert_eq!(quick, "0043\n");
        assert!(t0.elapsed() < Duration::from_millis(100));

        // 3. Waiting on the same blocked prop times out with exact Perl 5 message.
        let err = reg
            .resolve_or_compute_with_timeout(
                gid,
                "main::InLongSleep",
                "InLongSleep",
                "\\p{InLongSleep}",
                false,
                Duration::from_millis(40),
                || Ok("unused".to_owned()),
            )
            .unwrap_err();
        assert_eq!(
            err,
            "Timeout waiting for another thread to define \"InLongSleep\" in regex; marked by <-- HERE in m/\\p{InLongSleep} <-- HERE /\n"
        );
        assert_eq!(slow.join().unwrap().unwrap(), "0042\n");
    }

    #[test]
    fn threads_shared_concurrent_os_threads_lock_and_cond_wait() {
        ensure_hooks();
        let (out, code, _) = crate::eval_capture(
            r#"
            use strict;
            use warnings;
            use threads;
            use threads::shared;

            my $counter : shared = 0;
            my $ready   : shared = 0;
            my @arr     : shared = (10, 20);
            my %map     : shared = (init => 'yes');

            my $worker = threads->create({ context => 'list' }, sub {
                lock($ready);
                until ($ready) {
                    cond_wait($ready);
                }
                {
                    lock($counter);
                    $counter += 41;
                }
                push @arr, 30;
                $map{worker} = 'done';
                return ($counter, scalar(@arr));
            });

            {
                lock($counter);
                $counter += 1;
            }
            {
                lock($ready);
                $ready = 1;
                cond_signal($ready);
            }

            my ($c, $n) = $worker->join();
            print "c=$counter,rc=$c,n=$n,arr=", join(',', @arr), ",map=$map{init}:$map{worker}";
            "#,
        )
        .expect("eval_capture concurrent shared");
        assert_eq!(code, 0);
        assert_eq!(out, "c=42,rc=42,n=3,arr=10,20,30,map=yes:done");
    }

    #[test]
    fn threads_os_isolation_and_closure_return() {
        ensure_hooks();
        let (out, code, _) = crate::eval_capture(
            r#"
            use strict;
            use warnings;
            use threads;

            my $x = 'parent';
            my $t = threads->create(sub {
                $x = 'child';
                my $cap = 'from_child';
                return sub { sub { $cap } };
            });
            my $fn = $t->join();
            print "$x:", $fn->()->();
            "#,
        )
        .expect("eval_capture closure return");
        assert_eq!(code, 0);
        assert_eq!(out, "parent:from_child");
    }

    #[test]
    fn threads_shared_scalar_ref_deref_lock_and_cond_wait() {
        ensure_hooks();
        let (out, code, _) = crate::eval_capture(
            r#"
            use strict;
            use warnings;
            use threads;
            use threads::shared;

            sub lock_then_update {
                my $l_r = shift;
                lock $$l_r;
                cond_wait($$l_r) until $$l_r eq "B";
                $$l_r = "C";
                cond_signal $$l_r;
            }

            my $lock : shared = "A";
            my $r = \$lock;
            my $t;
            {
                lock $$r;
                $t = threads->new(\&lock_then_update, $r);
                $lock = "B";
                cond_signal $lock;
            }
            {
                lock $lock;
                cond_wait($lock) until $lock eq "C";
            }
            $t->join;
            print "pass:$lock:$$r";
            "#,
        )
        .expect("eval_capture scalar ref deref shared");
        assert_eq!(code, 0);
        assert_eq!(out, "pass:C:C");
    }

    #[test]
    fn expand_user_props_ranges_set_ops_builtin_override_and_in_char_class() {
        ensure_hooks();
        let mut vm = crate::Vm::new();
        vm.run_source(
            r#"
            sub IsMyUniClass {
                return "0030\t004F\n";
            }
            sub Other::IsClass {
                return "0040 005F\n";
            }
            sub A::B::Intersection {
                return "+main::IsMyUniClass\n&Other::IsClass\n";
            }
            sub InConsonant {
                return "+utf8::Lowercase\n&utf8::ASCII\n-61\n-65\n-69\n-6F\n-75\n";
            }
            sub InNotKana {
                return "!utf8::InHiragana # comment\n-utf8::InKatakana\n+utf8::IsCn\n";
            }
            sub InLatin1 {
                return "0100\t10FFFF";
            }
            "#,
            "-e",
        )
        .expect("define user props");

        // Fast-exit on pattern without \p{ / \P{
        assert!(expand_user_props(&mut vm, "abc+\\d+", false, SymId::MAIN)
            .unwrap()
            .is_none());

        // Built-in without user override is untouched -> Ok(None)
        assert!(expand_user_props(&mut vm, "\\p{InGreek}+", false, SymId::MAIN)
            .unwrap()
            .is_none());

        // Cross-package intersection `A::B::Intersection` = 0x40..=0x4F (`@`..`O`)
        let exp_inter = expand_user_props(&mut vm, "^\\p{A::B::Intersection}$", false, SymId::MAIN)
            .unwrap()
            .expect("expanded intersection");
        let rx_inter = CompiledRegex::compile(&exp_inter, RegexFlags::default()).unwrap();
        assert!(rx_inter.find_from("@", 0).is_some());
        assert!(rx_inter.find_from("O", 0).is_some());
        assert!(rx_inter.find_from("9", 0).is_none());
        assert!(rx_inter.find_from("P", 0).is_none());

        // Set ops (`+`, `&`, `-`) with `utf8::` built-ins: `InConsonant`
        let exp_cons = expand_user_props(&mut vm, "^\\p{InConsonant}$", false, SymId::MAIN)
            .unwrap()
            .expect("expanded consonant");
        let rx_cons = CompiledRegex::compile(&exp_cons, RegexFlags::default()).unwrap();
        assert!(rx_cons.find_from("d", 0).is_some());
        assert!(rx_cons.find_from("e", 0).is_none());
        assert!(rx_cons.find_from("D", 0).is_none());

        // Complement `!` + `-` + `+`: `InNotKana` (U+3040 is Cn -> matches; U+3041 is Hiragana Lo -> no)
        let exp_nk = expand_user_props(&mut vm, "^\\p{InNotKana}$", false, SymId::MAIN)
            .unwrap()
            .expect("expanded not kana");
        let rx_nk = CompiledRegex::compile(&exp_nk, RegexFlags::default()).unwrap();
        assert!(rx_nk.find_from("\u{3040}", 0).is_some());
        assert!(rx_nk.find_from("\u{3041}", 0).is_none());

        // User sub `InLatin1` overrides built-in `InLatin1`
        let exp_l1 = expand_user_props(&mut vm, "^\\p{InLatin1}$", false, SymId::MAIN)
            .unwrap()
            .expect("expanded InLatin1 override");
        let rx_l1 = CompiledRegex::compile(&exp_l1, RegexFlags::default()).unwrap();
        assert!(rx_l1.find_from("\u{0100}", 0).is_some());
        assert!(rx_l1.find_from("\u{00FF}", 0).is_none());

        // Inside `[...]` for both `\p{...}` and `\P{...}`
        let exp_cc = expand_user_props(&mut vm, "^[\\p{A::B::Intersection}z]$", false, SymId::MAIN)
            .unwrap()
            .expect("expanded inside char class");
        let rx_cc = CompiledRegex::compile(&exp_cc, RegexFlags::default()).unwrap();
        assert!(rx_cc.find_from("A", 0).is_some());
        assert!(rx_cc.find_from("z", 0).is_some());
        assert!(rx_cc.find_from("a", 0).is_none());

        let exp_cc_neg = expand_user_props(&mut vm, "^[\\P{InLatin1}]$", false, SymId::MAIN)
            .unwrap()
            .expect("expanded negated inside char class");
        let rx_cc_neg = CompiledRegex::compile(&exp_cc_neg, RegexFlags::default()).unwrap();
        assert!(rx_cc_neg.find_from("\u{00FF}", 0).is_some());
        assert!(rx_cc_neg.find_from("\u{0100}", 0).is_none());

        // Block-scoped `package Foo; qr/\p{IsProperty}/` passed to a `main::` sub (uni/class.t #12)
        vm.capture_stdout = Some(Vec::new());
        vm.run_source(
            r#"
            sub check_rx {
                my ($s, $rx) = @_;
                print(($s =~ $rx) ? "MATCH" : "NO");
            }
            {
                package FooPropPkg;
                my @chars = (ord("a"));
                sub IsProperty { sprintf("%04X", $chars[0]) }
                main::check_rx("a", qr/\p{IsProperty}/);
            }
            "#,
            "-e",
        )
        .expect("block-scoped package qr user prop");
        let out = String::from_utf8(vm.capture_stdout.take().unwrap()).unwrap();
        assert_eq!(out, "MATCH");
    }

    #[test]
    fn expand_user_props_folded_caching_and_error_diagnostics() {
        ensure_hooks();
        let mut vm = crate::Vm::new();
        vm.run_source(
            r#"
            our $cased_calls = 0;
            our $folded_calls = 0;
            sub IsMyUpper {
                my $caseless = shift;
                if ($caseless) {
                    die "Called twice folded" if $folded_calls++;
                    return "+utf8::Alphabetic\n&utf8::ASCII";
                } else {
                    die "Called twice cased" if $cased_calls++;
                    return "+utf8::Uppercase\n&utf8::ASCII";
                }
            }
            sub InRecursedA { "+main::InRecursedB\n" }
            sub InRecursedB { "+main::InRecursedC\n" }
            sub InRecursedC { "+main::InRecursedA\n" }
            sub IsOverflow { "0\t80000000000000000#comment" }
            sub IsRangeReversed { "200 100#comment" }
            sub IsNonHex { "BEEF CAGED#comment" }
            sub IsDeath { die "boom\n" }
            "#,
            "-e",
        )
        .expect("define diagnostic props");

        // Cased call cached (calling twice does not invoke IsMyUpper twice)
        let c1 = expand_user_props(&mut vm, "^\\p{IsMyUpper}$", false, SymId::MAIN)
            .unwrap()
            .unwrap();
        let c2 = expand_user_props(&mut vm, "^\\p{IsMyUpper}$", false, SymId::MAIN)
            .unwrap()
            .unwrap();
        assert_eq!(c1, c2);
        let rx_c = CompiledRegex::compile(&c1, RegexFlags::default()).unwrap();
        assert!(rx_c.find_from("M", 0).is_some());
        assert!(rx_c.find_from("m", 0).is_none());

        // Folded (/i) call cached separately
        let f1 = expand_user_props(&mut vm, "^\\p{IsMyUpper}$", true, SymId::MAIN)
            .unwrap()
            .unwrap();
        let f2 = expand_user_props(&mut vm, "^\\p{IsMyUpper}$", true, SymId::MAIN)
            .unwrap()
            .unwrap();
        assert_eq!(f1, f2);
        let mut iflags = RegexFlags::default();
        iflags.case_insensitive = true;
        let rx_f = CompiledRegex::compile(&f1, iflags).unwrap();
        assert!(rx_f.find_from("M", 0).is_some());
        assert!(rx_f.find_from("m", 0).is_some());

        // Cycle detection chain (compile-time known uses display name at outer frame)
        let rec_err = expand_user_props(&mut vm, "\\p{InRecursedA}", false, SymId::MAIN).unwrap_err();
        assert_eq!(
            rec_err.trim_end(),
            "Infinite recursion in user-defined property \"main::InRecursedA\" in expansion of main::InRecursedC in expansion of main::InRecursedB in expansion of InRecursedA"
        );

        // Overflow (> i64::MAX) — non-deferred uses unqualified display name
        let ov_err = expand_user_props(&mut vm, "\\p{IsOverflow}", false, SymId::MAIN).unwrap_err();
        assert!(
            ov_err.contains("Code point too large in \"0\t80000000000000000#comment\" in expansion of IsOverflow"),
            "unexpected overflow error: {}",
            ov_err
        );

        // Deferred forward-reference uses package-qualified name (`main::IsOverflow`)
        {
            let rt = vm_thread_runtime(&mut vm);
            let gid = rt.group_id;
            rt.user_prop_registry.mark_deferred(gid, "main::IsOverflow");
        }
        let ov_def_err =
            expand_user_props(&mut vm, "\\p{IsOverflow}", false, SymId::MAIN).unwrap_err();
        assert!(
            ov_def_err.contains("Code point too large in \"0\t80000000000000000#comment\" in expansion of main::IsOverflow"),
            "unexpected deferred overflow error: {}",
            ov_def_err
        );

        // Reversed range
        let rev_err = expand_user_props(&mut vm, "\\p{IsRangeReversed}", false, SymId::MAIN).unwrap_err();
        assert!(
            rev_err.contains("Illegal range in \"200 100#comment\" in expansion of IsRangeReversed"),
            "unexpected reversed error: {}",
            rev_err
        );

        // Non-hex line (comment stripped)
        let hex_err = expand_user_props(&mut vm, "\\p{IsNonHex}", false, SymId::MAIN).unwrap_err();
        assert!(
            hex_err.contains("Can't find Unicode property definition \"BEEF CAGED\" in expansion of IsNonHex"),
            "unexpected non-hex error: {}",
            hex_err
        );

        // User sub calls `die`
        let die_err = expand_user_props(&mut vm, "\\p{IsDeath}", false, SymId::MAIN).unwrap_err();
        assert!(
            die_err.contains("boom in expansion of IsDeath"),
            "unexpected die error: {}",
            die_err
        );
    }

    #[test]
    fn expand_user_props_concurrent_nonblocking_and_timeout() {
        ensure_hooks();
        let shared_rt = VmThreadRuntime::new_root();
        let gid = shared_rt.group_id;
        let reg = Arc::clone(&shared_rt.user_prop_registry);
        let started = Arc::new((Mutex::new(false), Condvar::new()));
        let started_c = Arc::clone(&started);
        let rt1 = shared_rt.clone();

        // Thread 1 holds `main::InLongSleep` in `Defining` state via `expand_user_props`
        // (simulated by holding the shared registry slot while a second VM in the same thread group runs).
        let slow_thr = std::thread::spawn(move || {
            let mut vm1 = crate::Vm::new();
            *vm1.ext_state_mut::<Option<VmThreadRuntime>>(EXT_KEY_THREAD_RUNTIME) = Some(rt1);
            vm1.run_source(
                r#"
                sub InLongSleep {
                    select(undef, undef, undef, 0.35);
                    return "0042";
                }
                "#,
                "-e",
            )
            .unwrap();
            {
                let mut g = started_c.0.lock().unwrap();
                *g = true;
                started_c.1.notify_all();
            }
            expand_user_props(&mut vm1, "\\p{InLongSleep}", false, SymId::MAIN)
        });

        {
            let mut g = started.0.lock().unwrap();
            while !*g {
                g = started.1.wait(g).unwrap();
            }
        }
        std::thread::sleep(Duration::from_millis(40));

        // Thread 2 expands `InQuick` in the same thread group: must NOT block on `InLongSleep`.
        let mut vm2 = crate::Vm::new();
        *vm2.ext_state_mut::<Option<VmThreadRuntime>>(EXT_KEY_THREAD_RUNTIME) = Some(shared_rt);
        vm2.run_source(r#"sub InQuick { return "0043"; }"#, "-e").unwrap();
        let t0 = Instant::now();
        let quick = expand_user_props(&mut vm2, "\\p{InQuick}", false, SymId::MAIN)
            .unwrap()
            .expect("InQuick expanded");
        assert_eq!(quick, "[\\x{0043}]");
        assert!(t0.elapsed() < Duration::from_millis(150));

        // Timeout check against the same `InLongSleep` entry while still defining.
        let timeout_err = reg
            .resolve_or_compute_with_timeout(
                gid,
                "main::InLongSleep",
                "InLongSleep",
                "\\p{InLongSleep}",
                false,
                Duration::from_millis(40),
                || Ok("unused".to_owned()),
            )
            .unwrap_err();
        assert!(
            timeout_err.contains("Timeout waiting for another thread to define \"InLongSleep\" in regex"),
            "unexpected timeout err: {}",
            timeout_err
        );

        let slow_res = slow_thr.join().unwrap().unwrap().unwrap();
        assert_eq!(slow_res, "[\\x{0042}]");
    }

    #[test]
    fn filter_util_call_line_block_exact_preserve_and_stacking() {
        ensure_hooks();
        let mut vm = crate::Vm::new();
        vm.capture_stdout = Some(Vec::new());
        vm.capture_stderr = Some(Vec::new());

        // 1. Simple rot13 filter + filter_read()
        vm.run_source(
            r#"
            use Filter::Util::Call;
            sub rot13_filter {
                filter_add(sub {
                    my $status = filter_read();
                    tr/A-Za-z/N-ZA-Mn-za-m/;
                    $status;
                });
            }
            "#,
            "-e",
        )
        .unwrap();
        filter_util_push_stream(&mut vm, "cnff(\"uryyb\");\n".to_owned());
        assert!(!filter_util_has_active_filters(&vm));
        vm.run_source("rot13_filter();", "-e").unwrap();
        assert!(filter_util_has_active_filters(&vm));
        let out = filter_util_drain_filtered(&mut vm).unwrap();
        filter_util_pop_stream(&mut vm);
        assert_eq!(out, "pass(\"hello\");\n");

        // 2. Upstream @INC filter + downstream filter_add preserving existing `$_`
        let inc_rot13 = vm
            .run_source_in_file(
                r#"
                sub { tr/A-Za-z/N-ZA-Mn-za-m/; return; }
                "#,
                "-e",
                SymId::MAIN,
            )
            .unwrap();
        filter_util_push_inc_stream(
            &mut vm,
            vec!["pass(\"twice\");\n".to_owned()],
            Some(inc_rot13),
            None,
        );
        vm.heap.release(inc_rot13);
        vm.run_source(
            r#"
            filter_add(sub {
                my $prev = $_;
                my $test = "fzrt!";
                $_ = $test;
                my $status = filter_read();
                my $got = substr $_, 0, length $test, '';
                die "clobbered: got=$got" unless $got eq $test;
                tr/A-Za-z/N-ZA-Mn-za-m/;
                $_ = $prev . $_;
                $status;
            });
            "#,
            "-e",
        )
        .unwrap();
        let out2 = filter_util_drain_filtered(&mut vm).unwrap();
        filter_util_pop_stream(&mut vm);
        assert_eq!(out2, "pass(\"twice\");\n");

        // 3. Block mode `filter_read(1)` + line mode 1-newline cap on multi-line upstream
        let inc_triple = vm
            .run_source_in_file(r#"sub { $_ .= $_ . $_; return; }"#, "-e", SymId::MAIN)
            .unwrap();
        filter_util_push_inc_stream(
            &mut vm,
            vec!["line1\n".to_owned()],
            Some(inc_triple),
            None,
        );
        vm.heap.release(inc_triple);
        vm.run_source(
            r#"
            filter_add(sub {
                my $out = $_;
                $_ = '';
                my $st = filter_read();
                my $nl = tr/\n//;
                die "too many newlines: $nl" if $nl > 1;
                $_ = $out . $_ if defined $out;
                $st;
            });
            "#,
            "-e",
        )
        .unwrap();
        let out3 = filter_util_drain_filtered(&mut vm).unwrap();
        filter_util_pop_stream(&mut vm);
        assert_eq!(out3, "line1\nline1\nline1\n");

        // 4. Block mode `filter_read(2)` and `filter_read_exact(4)` and `filter_del()`
        filter_util_push_stream(&mut vm, "abcdef\n".to_owned());
        vm.run_source(
            r#"
            filter_add(sub {
                my $st = filter_read(2);
                die "too long: " . length($_) if length($_) > 2;
                $_ = uc($_);
                $st;
            });
            "#,
            "-e",
        )
        .unwrap();
        let chunk_a = filter_util_read_chunk(&mut vm, Some(2)).unwrap().unwrap();
        assert_eq!(chunk_a, "AB");
        let chunk_rest = filter_util_drain_filtered(&mut vm).unwrap();
        filter_util_pop_stream(&mut vm);
        assert_eq!(chunk_rest, "CDEF\n");

        filter_util_push_stream(&mut vm, "12\n34\n56\n".to_owned());
        vm.run_source(
            r#"
            filter_add(sub {
                my $st = filter_read_exact(4);
                filter_del();
                $st;
            });
            "#,
            "-e",
        )
        .unwrap();
        let exact_out = filter_util_drain_filtered(&mut vm).unwrap();
        filter_util_pop_stream(&mut vm);
        assert_eq!(exact_out, "12\n34\n56\n");
    }

    #[test]
    fn r10_lane5_re_no_redefine_config_longdbl_warnings_and_attrs() {
        ensure_hooks();
        let mut vm = crate::Vm::new();
        vm.capture_stdout = Some(Vec::new());
        vm.capture_stderr = Some(Vec::new());

        // 1. re::is_regexp / re::regexp_pattern do not emit redefine warnings
        vm.run_source(
            r#"
            use warnings;
            use re;
            use re qw(is_regexp regexp_pattern);
            use re 'strict';
            print is_regexp(qr/abc/) ? "1" : "0";
            "#,
            "-e",
        )
        .unwrap();
        let stderr = String::from_utf8_lossy(vm.capture_stderr.as_ref().unwrap());
        assert!(
            !stderr.contains("redefined"),
            "unexpected re redefine warning: {stderr}"
        );
        let stdout = String::from_utf8_lossy(vm.capture_stdout.as_ref().unwrap());
        assert_eq!(stdout, "1");

        // 2. Config{longdblsize} == 8 and matches length(pack("D", 0))
        vm.capture_stdout = Some(Vec::new());
        vm.run_source(
            r#"
            use Config;
            print "$Config{d_longdbl}:$Config{longdblsize}:" . length(pack("D", 0));
            "#,
            "-e",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(vm.capture_stdout.as_ref().unwrap()),
            "define:8:8"
        );

        // 3. warnings::enabled for imprecision and experimental::*
        vm.capture_stdout = Some(Vec::new());
        vm.run_source(
            r#"
            use warnings 'imprecision';
            my $a = warnings::enabled('imprecision') ? 1 : 0;
            my $b = warnings::enabled('experimental::regex_sets') ? 1 : 0;
            my $c = warnings::enabled('experimental::uniprop_wildcards') ? 1 : 0;
            print "$a:$b:$c";
            "#,
            "-e",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(vm.capture_stdout.as_ref().unwrap()),
            "1:1:1"
        );

        // 4. attributes::import('lvalue') on stub does not warn; :shared without threads::shared does not tie
        vm.capture_stdout = Some(Vec::new());
        vm.capture_stderr = Some(Vec::new());
        vm.run_source(
            r#"
            use warnings;
            my $w = '';
            local $SIG{__WARN__} = sub { $w .= shift };
            use attributes __PACKAGE__, \&undef_stub_r10, 'lvalue';
            my %h :shared;
            $h{e}++;
            print "$w|", (tied(%h) ? "TIED" : "PLAIN"), "|$h{e}";
            "#,
            "-e",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(vm.capture_stdout.as_ref().unwrap()),
            "|PLAIN|1"
        );

        // 5. Unicode::UCD::MAX_CP matches 64-bit Perl 5 (i64::MAX == 0x7FFF_FFFF_FFFF_FFFF)
        vm.capture_stdout = Some(Vec::new());
        vm.run_source(
            r#"
            use Unicode::UCD;
            my $hex = sprintf("%X", $Unicode::UCD::MAX_CP);
            my $inf = $hex =~ s/^7/F/r;
            print "$hex:$inf";
            "#,
            "-e",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(vm.capture_stdout.as_ref().unwrap()),
            "7FFFFFFFFFFFFFFF:FFFFFFFFFFFFFFFF"
        );
    }

    #[test]
    fn r13_scalar_util_tainted_constant_import_and_stacked_filter_del() {
        ensure_hooks();
        // 1. Scalar::Util::tainted, isdual, openhandle, readonly
        let mut vm = Vm::new();
        vm.taint_mode = 1;
        vm.set_program_name("taint_unit_test.pl");
        vm.seed_taint_env_if_needed();
        vm.capture_stdout = Some(Vec::new());
        vm.run_source(
            r#"
            use Scalar::Util qw(tainted isdual dualvar openhandle readonly);
            my $d = dualvar(42, "hello");
            my $x = "clean";
            my $ro = "locked_val";
            Internals::SvREADONLY($ro, 1);
            print join(":",
                tainted($0),
                tainted($x),
                isdual($d) ? 1 : 0,
                isdual($x) ? 1 : 0,
                openhandle(*STDOUT) ? 1 : 0,
                openhandle($x) ? 1 : 0,
                readonly($ro) ? 1 : 0,
                readonly($x) ? 1 : 0,
            );
            "#,
            "-e",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(vm.capture_stdout.as_ref().unwrap()),
            "1:0:1:0:1:0:1:0"
        );

        // 2. BEGIN { require Config; require constant; constant->import(constcow => *Config::{NAME}) }
        let mut vm2 = Vm::new();
        vm2.capture_stdout = Some(Vec::new());
        vm2.run_source(
            r#"
            BEGIN {
                require Config;
                require constant;
                constant->import(constcow => *Config::{NAME});
            }
            my $a = constcow =~ s/Config/David/r;
            print $a;
            "#,
            "-e",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(vm2.capture_stdout.as_ref().unwrap()),
            "David::"
        );

        // 3. Stacked Filter::Util::Call with inner filter_del() + blessed CODE ref
        let mut vm3 = Vm::new();
        vm3.capture_stdout = Some(Vec::new());
        vm3.run_source(
            r#"
            use Filter::Util::Call;
            package MyCodeFilter {
                sub filter {
                    my $s = Filter::Util::Call::filter_read();
                    s/foo/bar/g;
                    $s;
                }
            }
            "#,
            "-e",
        )
        .unwrap();
        filter_util_push_stream(&mut vm3, "foo1\nfoo2\n".to_owned());
        vm3.run_source(
            r#"
            use Filter::Util::Call;
            filter_add(sub {
                my $s = filter_read();
                tr/a-z/A-Z/;
                filter_del();
                $s;
            });
            filter_add(bless sub { die "should call ->filter" }, 'MyCodeFilter');
            "#,
            "-e",
        )
        .unwrap();
        let drained = filter_util_drain_filtered(&mut vm3).unwrap();
        filter_util_pop_stream(&mut vm3);
        assert_eq!(drained, "FOO1\nbar2\n");
    }

    #[test]
    fn r14_lane5d_parser_stdlib_sort_lexsub_tie_gv() {
        // 1. sort(routine(1)) vs sort subname (...) (op/sort.t #65)
        let mut vm1 = Vm::new();
        vm1.capture_stdout = Some(Vec::new());
        vm1.run_source(
            r#"
            sub routine { "two", "one" }
            my @a = sort(routine(1));
            my @b = sort CORE::reverse (4, 1, 3, 2);
            print "@a|@b";
            "#,
            "-e",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(vm1.capture_stdout.as_ref().unwrap()),
            "one two|1 2 3 4"
        );

        // 2. state sub & my sub used as overload qr method (op/lexsub.t #67 & #130)
        let mut vm2 = Vm::new();
        vm2.capture_stdout = Some(Vec::new());
        vm2.run_source(
            r#"
            use feature qw(lexical_subs state);
            {
                state sub quire { qr "quires" }
                package o { use overload qr => \&quire }
                print(("quires" =~ bless([], 'o')) ? "S1" : "S0");
            }
            {
                my sub quire { qr "quires" }
                package mo { use overload qr => \&quire }
                print(("quires" =~ bless([], 'mo')) ? "M1" : "M0");
            }
            "#,
            "-e",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(vm2.capture_stdout.as_ref().unwrap()),
            "S1M1"
        );

        // 3. eval '$x+' and 10-error recovery in eval $bad (op/tie.t #41)
        let mut vm3 = Vm::new();
        vm3.capture_stdout = Some(Vec::new());
        vm3.run_source(
            r#"
            my $bad = q{$x+;$x+;$x+;$x+;$x+;$x+;$x+;$x+;$x+$x+;$x+;$x+;$x+;$x+;;$x+;};
            eval q{$x+};
            my $c1 = 0; $c1++ while $@ =~ /syntax error at/g;
            eval $bad;
            my $c2 = 0; $c2++ while $@ =~ /syntax error at/g;
            print "$c1,$c2";
            "#,
            "-e",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(vm3.capture_stdout.as_ref().unwrap()),
            "1,10"
        );

        // 4. utf8::encode on tied array element (op/tie.t #85)
        let mut vm4 = Vm::new();
        vm4.capture_stdout = Some(Vec::new());
        vm4.run_source(
            r#"
            use Tie::Array;
            my @x;
            tie @x, 'Tie::StdArray';
            @x = ("\xff");
            utf8::encode($x[0]);
            print join(":", map sprintf("%x", ord($_)), split //, $x[0]);
            "#,
            "-e",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(vm4.capture_stdout.as_ref().unwrap()),
            "c3:bf"
        );

        // 5. use constant bar => *foo survives BEGIN { undef *foo } + list constant prototype (op/gv.t #267)
        let mut vm5 = Vm::new();
        vm5.capture_stdout = Some(Vec::new());
        vm5.run_source(
            r#"
            package glob_const_t {
                sub foo { 42 }
                use constant bar => *foo;
                use constant lst => (1, 2, 3);
                BEGIN { undef *foo }
                my $r1 = eval { bar->() };
                my $r2 = eval { &{+bar} };
                my $p = defined(prototype(\&lst)) ? prototype(\&lst) : "UNDEF";
                print "$r1|$r2|[$p]";
            }
            "#,
            "-e",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8_lossy(vm5.capture_stdout.as_ref().unwrap()),
            "42|42|[]"
        );
    }
}
