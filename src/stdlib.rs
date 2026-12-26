use std::cell::RefCell;
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream, ToSocketAddrs};
#[cfg(all(unix, not(target_arch = "wasm32")))]
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustc_hash::{FxHashMap, FxHashSet};

use crate::builtins::{
    pack_sockaddr_in_bytes, pack_sockaddr_un_bytes, perl_str_to_raw_bytes, raw_bytes_to_perl_str,
    resolve_io_id_ext, set_os_errno, unpack_sockaddr_in_bytes, unpack_sockaddr_un_bytes,
};
use crate::bytecode::{warn_flags, Context, Op};
use crate::gc::{GcId, GlobObj, HeapObj, IoInner, IoObj, PerlHash};
use crate::intern::SymId;
use crate::value::Value;
use crate::vm::{NativeFn, SubEntry, Vm, VmResult};

static GENSYM_SEQ: AtomicU64 = AtomicU64::new(0);

#[inline]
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
        ensure_perlio_layer_nowarnings,
        find_file_in_inc,
        format_cant_locate_error,
        titlecase_char_string,
        universal_version,
    });
}

struct LockEntry {
    owner_tid: i64,
    count: u32,
    unguarded_scopes: Vec<(u32, usize, usize, usize)>,
}

struct ThreadSnapshot {
    dir_positions: Vec<(GcId, u32, usize)>,
    scalars: Vec<(GcId, u32, Value)>,
    empty_glob_scalars: Vec<(GcId, u32)>,
    arrays: Vec<(GcId, u32, Vec<Value>)>,
    hashes: Vec<(GcId, u32, Vec<(String, Value)>)>,
}

thread_local! {
    static UTF8_FLAGGED: RefCell<FxHashSet<(usize, u32, u32)>> =
        RefCell::new(FxHashSet::default());
    static ATTR_REGISTRY: RefCell<FxHashMap<(usize, u32, u32), Vec<String>>> =
        RefCell::new(FxHashMap::default());
    static SHARED_IDS: RefCell<FxHashSet<(usize, u32, u32)>> =
        RefCell::new(FxHashSet::default());
    static ACTIVE_LOCKS: RefCell<FxHashMap<(usize, u32, u32), LockEntry>> =
        RefCell::new(FxHashMap::default());
    static COND_SAVED_SCOPES: RefCell<FxHashMap<(usize, u32, u32), Vec<(u32, usize, usize, usize)>>> =
        RefCell::new(FxHashMap::default());
    static THREAD_LOCK_STACK: RefCell<Vec<Vec<(usize, u32, u32)>>> =
        const { RefCell::new(Vec::new()) };
    static THREAD_TID_STACK: RefCell<Vec<i64>> =
        const { RefCell::new(Vec::new()) };
    static THREADS_INTERNAL_GLOBS: RefCell<FxHashSet<(usize, u32, u32)>> =
        RefCell::new(FxHashSet::default());
    static THREAD_SNAPS: RefCell<Vec<ThreadSnapshot>> =
        const { RefCell::new(Vec::new()) };
    static CHARNAMES_CACHE: RefCell<Option<CharnamesTable>> = const { RefCell::new(None) };
}

pub fn mark_utf8_str_val(vm: &Vm, v: Value) {
    if let Some(id) = v.as_heap() {
        if matches!(vm.heap.get(id), Some(HeapObj::Str(_))) {
            let gen = vm.heap.slot_gen(id);
            let vm_addr = vm as *const Vm as usize;
            UTF8_FLAGGED.with(|set| {
                let mut s = set.borrow_mut();
                if s.len() > 256 {
                    s.retain(|&(va, gid, g)| va != vm_addr || vm.heap.is_alive_gen(GcId(gid), g));
                }
                s.insert((vm_addr, id.0, gen));
            });
        }
    }
}

pub fn is_utf8_flagged(vm: &Vm, v: Value) -> bool {
    let inner = if let Some(id) = v.as_heap() {
        if let Some(HeapObj::ScalarCell(x)) = vm.heap.get(id) {
            *x
        } else {
            v
        }
    } else {
        v
    };
    if let Some((b, l)) = inner.as_small_str() {
        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
        return s.chars().any(|c| (c as u32) > 0xFF);
    }
    if let Some(id) = inner.as_heap() {
        let vm_addr = vm as *const Vm as usize;
        let gen = vm.heap.slot_gen(id);
        let flagged = UTF8_FLAGGED.with(|set| {
            let s = set.borrow();
            !s.is_empty() && s.contains(&(vm_addr, id.0, gen))
        });
        if flagged {
            return true;
        }
        if let Some(slot) = vm.heap.slot(id) {
            match slot.header.ascii_state {
                1 | 3 | 4 => return false,
                2 => return true,
                _ => {}
            }
            if let HeapObj::Str(ref s) = slot.obj {
                if s.is_ascii() {
                    return false;
                }
                return s.as_bytes().iter().any(|&b| b >= 0xC4);
            }
        }
    }
    false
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

fn load_module_inner(
    vm: &mut Vm,
    mod_name: &str,
    negated: bool,
    args: Option<Vec<Value>>,
    caller_pkg: SymId,
    do_import: bool,
) -> VmResult<()> {
    let inc_is_default = vm
        .get_global_array_opt(SymId::MAIN, SymId::INC)
        .and_then(|id| {
            if vm.tied_arrays.contains_live(id, &vm.heap) {
                return Some(false);
            }
            match vm.heap.get(id) {
                Some(HeapObj::Array(a)) => Some(a.len() <= 1),
                _ => None,
            }
        })
        .unwrap_or(true);
    if negated
        && inc_is_default
        && matches!(mod_name, "strict" | "warnings" | "utf8" | "integer" | "feature")
    {
        if mod_name == "warnings" && do_import {
            apply_warnings_reserved_hint(vm, true, args.as_deref());
        }
        return Ok(());
    }
    if !negated && inc_is_default && mod_name == "overload" {
        if !vm.has_inc("overload.pm") {
            let pkg = vm.interner.intern("overload");
            register_native(vm, pkg, "import", overload_import, false);
            register_native(vm, pkg, "unimport", overload_unimport, false);
            register_native(vm, pkg, "constant", overload_constant, false);
            register_native(vm, pkg, "remove_constant", overload_remove_constant, false);
            register_native(vm, pkg, "Overloaded", overload_overloaded, false);
            register_native(vm, pkg, "StrVal", overload_strval, false);
            register_native(vm, pkg, "AddrRef", overload_addrref, false);
            register_native(vm, pkg, "Method", overload_method, false);
            let val = vm.heap.alloc_str("<pragma:overload>".to_owned());
            vm.set_inc("overload.pm", val);
            vm.heap.release(val);
        }
        if do_import {
            if let Some(import_args) = args {
                let mut i = 0;
                while i + 1 < import_args.len() {
                    let op = import_args[i].to_perl_string(&vm.heap, &vm.interner).into_owned();
                    let handler = import_args[i + 1];
                    vm.set_overload(caller_pkg, op, handler);
                    i += 2;
                }
            }
        }
        return Ok(());
    }
    if !negated
        && inc_is_default
        && matches!(mod_name, "strict" | "warnings" | "utf8" | "integer" | "feature")
    {
        let (inc_key, tag) = match mod_name {
            "strict" => ("strict.pm", "<pragma:strict>"),
            "warnings" => ("warnings.pm", "<native:warnings>"),
            "utf8" => ("utf8.pm", "<native:utf8>"),
            "integer" => ("integer.pm", "<pragma:integer>"),
            "feature" => ("feature.pm", "<pragma:feature>"),
            _ => unreachable!(),
        };
        if !vm.has_inc(inc_key) {
            if mod_name == "warnings" {
                let pkg = SymId::WARNINGS;
                register_native(vm, pkg, "import", warnings_import, false);
                register_native(vm, pkg, "unimport", warnings_unimport, false);
                register_native(vm, pkg, "enabled", warnings_enabled, false);
                register_native(vm, pkg, "_enabled_at", warnings_enabled_at, false);
                register_native(vm, pkg, "warn", warnings_warn, false);
                register_native(vm, pkg, "warnif", warnings_warnif, false);
            } else if mod_name == "utf8" {
                let pkg = SymId::UTF8;
                register_native(vm, pkg, "native_to_unicode", utf8_identity, false);
                register_native(vm, pkg, "unicode_to_native", utf8_identity, false);
                register_native(vm, pkg, "is_utf8", utf8_true, false);
                register_native(vm, pkg, "upgrade", utf8_upgrade, false);
                register_native(vm, pkg, "downgrade", utf8_downgrade, false);
                register_native(vm, pkg, "encode", utf8_encode, false);
                register_native(vm, pkg, "decode", utf8_decode, false);
                register_native(vm, pkg, "valid", utf8_valid, false);
            }
            let val = vm.heap.alloc_str(tag.to_owned());
            vm.set_inc(inc_key, val);
            vm.heap.release(val);
        }
        if mod_name == "warnings" && do_import {
            apply_warnings_reserved_hint(vm, false, args.as_deref());
        }
        return Ok(());
    }
    if !negated
        && do_import
        && args.is_none()
        && caller_pkg == SymId::MAIN
        && mod_name == "re"
        && vm.re_loaded
        && !vm.has_inc("re.pm")
    {
        let re_pkg = vm.interner.intern("re");
        let pat_sym = vm.interner.intern("regexp_pattern");
        if vm.find_sub_in_pkg(re_pkg, pat_sym).is_none() {
            register_re_core_subs(vm, re_pkg);
            return Ok(());
        }
    }
    load_module_slow(vm, mod_name, negated, args, caller_pkg, do_import)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn register_re_core_subs(vm: &mut Vm, pkg: SymId) {
    register_native(vm, pkg, "is_regexp", re_is_regexp, false);
    register_native(vm, pkg, "regexp_pattern", re_regexp_pattern, false);
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn load_module_slow(
    vm: &mut Vm,
    mod_name: &str,
    negated: bool,
    args: Option<Vec<Value>>,
    caller_pkg: SymId,
    do_import: bool,
) -> VmResult<()> {
    if negated {
        if mod_name == "mro" {
            vm.mro_c3_pkgs.remove(&caller_pkg);
            vm.bump_isa_epoch();
        }
        if do_import {
            let mod_pkg = vm.interner.intern(mod_name);
            let unimp_sym = vm.interner.intern("unimport");
            if let Some(mval) = vm.find_sub_in_pkg(mod_pkg, unimp_sym) {
                let mut call_args = Vec::new();
                call_args.push(vm.heap.alloc_str(mod_name.to_owned()));
                if let Some(extra) = args {
                    for a in extra {
                        vm.heap.retain(a);
                        call_args.push(a);
                    }
                }
                let saved_list = std::mem::take(&mut vm.list_buf);
                let saved_lw = vm.list_written;
                let res = vm.call_value(mval, call_args, Context::Void);
                for v in vm.list_buf.drain(..) {
                    vm.heap.release(v);
                }
                vm.list_buf = saved_list;
                vm.list_written = saved_lw;
                let r = res?;
                vm.heap.release(r);
            }
        }
        return Ok(());
    }
    let inc_key = format!("{}.pm", mod_name.replace("::", "/"));
    let already_loaded = vm.has_inc(&inc_key);

    if !already_loaded {
        // Walk `@INC` in exact array order per Perl 5 `require` semantics:
        // - Supports tied `@INC` (FETCHSIZE/FETCH) and tied scalar elements inside `@INC`.
        // - Supports CODEREF, unblessed ARRAYREF (`[$code, @args]`), and blessed object (`->INC`).
        // - Non-searchable paths (`/`, `./`, `../`) skip dir searches and still consult `@INC` hooks.
        // - Sets `$INC{$inc_key} = $hook` unless the hook already populated `$INC{$inc_key}`.
        let is_non_searchable = inc_key.starts_with('/')
            || inc_key.starts_with("./")
            || inc_key.starts_with("../");
        let inc_entries = read_inc_array(vm)?;
        let mut loaded = false;
        let mut tried_native = is_non_searchable;
        for &entry in &inc_entries {
            let hook_call_opt = match resolve_inc_hook(vm, entry, &inc_key, do_import) {
                Ok(h) => h,
                Err(e) => {
                    for &v in &inc_entries {
                        vm.heap.release(v);
                    }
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
                        for &v in &inc_entries {
                            vm.heap.release(v);
                        }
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
                            for &v in &inc_entries {
                                vm.heap.release(v);
                            }
                            return Err(e);
                        }
                    };
                    if !vm.has_inc(&inc_key) {
                        vm.heap.retain(entry);
                        vm.set_inc(&inc_key, entry);
                        vm.heap.release(entry);
                    }
                    let saved_hints = vm.save_and_clear_live_hints();
                    let run_res = vm.run_source_in_file(&src, &inc_key, SymId::MAIN);
                    vm.restore_and_release_live_hints(saved_hints);
                    for &v in &inc_entries {
                        vm.heap.release(v);
                    }
                    let mod_ret = run_res?;
                    let truthy = mod_ret.is_truthy(&vm.heap);
                    vm.heap.release(mod_ret);
                    if !truthy {
                        vm.remove_inc(&inc_key);
                        return Err(vm.err_at_cur_parts("", &inc_key, " did not return a true value"));
                    }
                    loaded = true;
                    break;
                }
                for it in ret_items {
                    vm.heap.release(it);
                }
                continue;
            }
            if !tried_native {
                tried_native = true;
                if register_native_module(vm, mod_name) {
                    let val = vm.heap.alloc_str(format!("<native:{}>", mod_name));
                    vm.set_inc(&inc_key, val);
                    vm.heap.release(val);
                    loaded = true;
                    break;
                }
            }
            if is_non_searchable || !entry.is_defined(&vm.heap) {
                continue;
            }
            let dir = entry.to_perl_string(&vm.heap, &vm.interner).into_owned();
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
                    .filter(|p| Path::new(p).is_file())
                    .or_else(|| Path::new(&pm_path).is_file().then_some(pm_path));
                if let Some(path) = chosen {
                    let code = match fs::read(&path) {
                        Ok(b) => vm.decode_require_source_bytes(&b),
                        Err(e) => {
                            for &v in &inc_entries {
                                vm.heap.release(v);
                            }
                            return Err(format!("Can't read {}: {}", path, e));
                        }
                    };
                    let pv = vm.heap.alloc_str(path.clone());
                    vm.set_inc(&inc_key, pv);
                    vm.heap.release(pv);
                    // Perl 5 clears compile-time `$^H` / `%^H` across `require` file boundaries
                    let saved_hints = vm.save_and_clear_live_hints();
                    let run_res = vm.run_source_in_file(&code, &path, SymId::MAIN);
                    vm.restore_and_release_live_hints(saved_hints);
                    for &v in &inc_entries {
                        vm.heap.release(v);
                    }
                    let rv = run_res?;
                    let truthy = rv.is_truthy(&vm.heap);
                    vm.heap.release(rv);
                    if !truthy {
                        vm.remove_inc(&inc_key);
                        return Err(vm.err_at_cur_parts("", &inc_key, " did not return a true value"));
                    }
                    loaded = true;
                    break;
                }
            }
        }
        if !loaded {
            for &v in &inc_entries {
                vm.heap.release(v);
            }
            if !tried_native && inc_entries.is_empty() {
                if register_native_module(vm, mod_name) {
                    let val = vm.heap.alloc_str(format!("<native:{}>", mod_name));
                    vm.set_inc(&inc_key, val);
                    vm.heap.release(val);
                    loaded = true;
                }
            }
            if !loaded && !is_non_searchable && register_builtin_pragma_module(vm, mod_name, &inc_key) {
                loaded = true;
            }
            if !loaded && mod_name == "AnyDBM_File" && !inc_entries.is_empty() {
                let val = vm.heap.alloc_str("<native:AnyDBM_File>".to_owned());
                vm.set_inc(&inc_key, val);
                vm.heap.release(val);
                let _ = vm.run_source_in_file(
                    "package AnyDBM_File; our @ISA = ('PerlRS::DBM'); 1;",
                    "<AnyDBM_File.pm>",
                    SymId::MAIN,
                );
                loaded = true;
            }
            if !loaded {
                return Err(format_cant_locate_error_mut(vm, &inc_key));
            }
        }
    }

    if !do_import {
        return Ok(());
    }

    // Special compile-time pragmas that take args
    if let Some(import_args) = args {
        match mod_name {
            "lib" => {
                let inc_id = vm.get_global_array(SymId::MAIN, SymId::INC);
                for a in import_args.into_iter().rev() {
                    vm.heap.retain(a);
                    if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(inc_id) {
                        arr.insert(0, a);
                    }
                }
                return Ok(());
            }
            "base" | "parent" => {
                let mod_sym = vm.interner.intern(mod_name);
                if vm.find_sub_in_pkg(mod_sym, SymId::IMPORT).is_none() {
                    register_native(vm, mod_sym, "import", base_or_parent_import, false);
                }
                let isa_id = vm.get_global_array(caller_pkg, SymId::ISA);
                for a in import_args {
                    let s = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    if s == "-norequire" {
                        continue;
                    }
                    let _ = load_module(vm, &s, false, None, caller_pkg);
                    let sv = vm.heap.alloc_str(s);
                    if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(isa_id) {
                        arr.push(sv);
                    }
                }
                vm.bump_isa_epoch();
                return Ok(());
            }
            "if" => {
                if import_args.len() >= 2 && import_args[0].is_truthy(&vm.heap) {
                    let target = import_args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
                    let rest = if import_args.len() > 2 {
                        Some(import_args[2..].to_vec())
                    } else {
                        None
                    };
                    load_module(vm, &target, negated, rest, caller_pkg)?;
                }
                return Ok(());
            }
            "constant" => {
                if import_args.len() == 1 {
                    let hash_entries: Option<Vec<(String, Value)>> = import_args[0]
                        .as_ref_target(&vm.heap)
                        .and_then(|hid| match vm.heap.get(hid) {
                            Some(HeapObj::Hash(m)) => Some(m.entries_vec()),
                            _ => None,
                        });
                    if let Some(entries) = hash_entries {
                        for (k, v) in entries {
                            let sym = vm.interner.intern(&k);
                            vm.register_constant_sub(caller_pkg, sym, v);
                        }
                    } else {
                        let name = import_args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
                        let sym = vm.interner.intern(&name);
                        vm.register_constant_list_sub(caller_pkg, sym, Vec::new());
                    }
                } else if import_args.len() == 2 {
                    let name = import_args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
                    let val = import_args[1];
                    let sym = vm.interner.intern(&name);
                    vm.register_constant_sub(caller_pkg, sym, val);
                } else if import_args.len() > 2 {
                    let name = import_args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
                    let sym = vm.interner.intern(&name);
                    vm.register_constant_list_sub(caller_pkg, sym, import_args[1..].to_vec());
                }
                return Ok(());
            }
            "Test::More" => {
                let mod_sym = vm.interner.intern(mod_name);
                export_symbols(vm, mod_sym, caller_pkg, &[]);
                if !import_args.is_empty() {
                    let _ = tm_plan(vm, import_args, Context::Void);
                }
                return Ok(());
            }
            "overload" => {
                let mut i = 0;
                while i + 1 < import_args.len() {
                    let op = import_args[i].to_perl_string(&vm.heap, &vm.interner).into_owned();
                    let handler = import_args[i + 1];
                    vm.set_overload(caller_pkg, op, handler);
                    i += 2;
                }
                return Ok(());
            }
            "mro" => {
                for a in import_args {
                    let s = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    if s == "c3" {
                        vm.mro_c3_pkgs.insert(caller_pkg);
                        vm.bump_isa_epoch();
                    } else if s == "dfs" {
                        vm.mro_c3_pkgs.remove(&caller_pkg);
                        vm.bump_isa_epoch();
                    }
                }
                return Ok(());
            }
            "fields" => {
                let fields_sym = vm.interner.intern("FIELDS");
                let hid = vm.get_global_hash(caller_pkg, fields_sym);
                let mut next_idx = match vm.heap.get(hid) {
                    Some(HeapObj::Hash(m)) => m.len() as i64 + 1,
                    _ => 1,
                };
                for arg in import_args {
                    let fname = arg.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    let val = Value::from_i48_unchecked(next_idx);
                    if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                        if m.get_str(&fname).is_none() {
                            m.insert(fname, val);
                            next_idx += 1;
                        }
                    }
                }
                return Ok(());
            }
            "vars" | "strict" | "warnings" | "utf8" | "feature" | "integer" | "bytes"
                | "PerlIO::scalar" | "locale" | "charnames" | "less" | "sigtrap"
                | "encoding" | "PerlIO" => {
                return Ok(());
            }
            _ => {
                // Call `Mod->import(@import_args)` if defined
                let mod_sym = vm.interner.intern(mod_name);
                if vm.find_sub_in_pkg(mod_sym, SymId::IMPORT).is_some() {
                    let mut call_args = Vec::with_capacity(import_args.len() + 1);
                    let mod_val = vm.heap.alloc_str(mod_name.to_owned());
                    call_args.push(mod_val);
                    call_args.extend(import_args);
                    let rv = vm.call_named_sub(mod_sym, SymId::IMPORT, call_args, Context::Void)?;
                    vm.heap.release(rv);
                } else if mod_name == "Exporter" {
                    // Nothing on bare use Exporter
                } else {
                    // Auto-export `@EXPORT` / requested `@EXPORT_OK` for native & pure-Perl modules!
                    export_symbols(vm, mod_sym, caller_pkg, &import_args);
                }
                return Ok(());
            }
        }
    } else {
        // Bare `use Mod;` -> call `import` or default `@EXPORT`
        let mod_sym = vm.interner.intern(mod_name);
        if vm.find_sub_in_pkg(mod_sym, SymId::IMPORT).is_some() {
            let mod_val = vm.heap.alloc_str(mod_name.to_owned());
            let rv = vm.call_named_sub(mod_sym, SymId::IMPORT, vec![mod_val], Context::Void)?;
            vm.heap.release(rv);
        } else {
            export_symbols(vm, mod_sym, caller_pkg, &[]);
        }
    }

    Ok(())
}

pub(crate) fn find_file_in_inc(vm: &Vm, rel: &str) -> Option<String> {
    find_in_inc(vm, rel)
}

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
            if cand_pmc.is_file() {
                return Some(cand_pmc.to_string_lossy().into_owned());
            }
        }
        let candidate = Path::new(base).join(rel);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    if let Some(ref pmc) = pmc_rel {
        if Path::new(pmc).is_file() {
            return Some(pmc.clone());
        }
    }
    if Path::new(rel).is_file() {
        return Some(rel.to_owned());
    }
    None
}

#[cold]
#[inline(never)]
fn export_symbols(vm: &mut Vm, from_pkg: SymId, to_pkg: SymId, requested: &[Value]) {
    let names: Vec<String> = if requested.is_empty() {
        if let Some(exp_id) = vm.get_global_array_opt(from_pkg, SymId::EXPORT) {
            match vm.heap.get(exp_id) {
                Some(HeapObj::Array(arr)) => arr
                    .iter()
                    .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
                    .collect(),
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        }
    } else {
        requested
            .iter()
            .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
            .collect()
    };

    for n in names {
        let short = n.strip_prefix('&').unwrap_or(&n);
        if short == ":DEFAULT" {
            export_symbols(vm, from_pkg, to_pkg, &[]);
            continue;
        }
        let tag_opt = if let Some(t) = short.strip_prefix(':') {
            Some(t)
        } else if let Some(tags_id) = vm.get_global_hash_opt(from_pkg, SymId::EXPORT_TAGS) {
            match vm.heap.get(tags_id) {
                Some(HeapObj::Hash(m)) if m.get(short).is_some() => Some(short),
                _ => None,
            }
        } else {
            None
        };
        if let Some(tag) = tag_opt {
            // Export tag from `%EXPORT_TAGS` (supports both `:tag` and bare POSIX `*_h` tags)
            if let Some(tags_id) = vm.get_global_hash_opt(from_pkg, SymId::EXPORT_TAGS) {
                let tag_vals: Vec<String> = match vm.heap.get(tags_id) {
                    Some(HeapObj::Hash(m)) => {
                        if let Some(v) = m.get(tag) {
                            if let Some(aid) = v.as_ref_target(&vm.heap) {
                                if let Some(HeapObj::Array(a)) = vm.heap.get(aid) {
                                    a.iter()
                                        .map(|x| x.to_perl_string(&vm.heap, &vm.interner).into_owned())
                                        .collect()
                                } else {
                                    Vec::new()
                                }
                            } else {
                                Vec::new()
                            }
                        } else {
                            Vec::new()
                        }
                    }
                    _ => Vec::new(),
                };
                for tv in tag_vals {
                    let sym = vm.interner.intern(&tv);
                    if let Some(code) = vm.find_sub_in_pkg(from_pkg, sym) {
                        vm.set_sub_val(to_pkg, sym, code);
                        if to_pkg != from_pkg {
                            vm.imported_cvs.insert((to_pkg, sym));
                        }
                    }
                }
            }
            continue;
        }
        let sym = vm.interner.intern(short);
        if let Some(code) = vm.find_sub_in_pkg(from_pkg, sym) {
            vm.set_sub_val(to_pkg, sym, code);
            if to_pkg != from_pkg {
                vm.imported_cvs.insert((to_pkg, sym));
            }
        }
    }
}

fn register_native(vm: &mut Vm, pkg: SymId, name: &str, f: NativeFn, default_export: bool) {
    let sym = vm.interner.intern(name);
    vm.register_native_sub(pkg, sym, f);
    if default_export {
        let arr_id = vm.get_global_array(pkg, SymId::EXPORT);
        let sv = vm.heap.alloc_str(name.to_owned());
        if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(arr_id) {
            arr.push(sv);
        }
    }
}

fn register_const(vm: &mut Vm, pkg: SymId, name: &str, val: Value, default_export: bool) {
    let sym = vm.interner.intern(name);
    vm.register_constant_sub(pkg, sym, val);
    vm.heap.release(val);
    if default_export {
        let arr_id = vm.get_global_array(pkg, SymId::EXPORT);
        let sv = vm.heap.alloc_str(name.to_owned());
        if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(arr_id) {
            arr.push(sv);
        }
    }
}

fn register_export_tag(vm: &mut Vm, pkg: SymId, tag: &str, names: &[&str]) {
    let mut vals = Vec::with_capacity(names.len());
    for &n in names {
        vals.push(vm.heap.alloc_str(n.to_owned()));
    }
    let ref_val = vm.heap.alloc_array_ref(vals);
    let tags_id = vm.get_global_hash(pkg, SymId::EXPORT_TAGS);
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn register_builtin_pragma_module(vm: &mut Vm, mod_name: &str, inc_key: &str) -> bool {
    if !matches!(
        mod_name,
        "strict" | "warnings" | "utf8" | "vars" | "feature" | "integer" | "bytes"
            | "overload" | "subs" | "lib" | "base" | "parent" | "constant" | "if"
            | "mro" | "Getopt::Std" | "Getopt::Long" | "PerlIO::scalar"
            | "locale" | "charnames" | "less" | "sigtrap" | "fields"
            | "attributes" | "Attribute::Handlers" | "encoding"
            | "Tie::Array" | "Tie::StdArray"
            | "Tie::Hash" | "Tie::StdHash" | "Tie::ExtraHash"
            | "Tie::RefHash" | "Tie::RefHash::Nestable"
            | "Tie::Scalar" | "Tie::StdScalar"
            | "Tie::Handle" | "Tie::StdHandle"
            | "version" | "PerlIO" | "Errno" | "NEXT" | "vmsish" | "experimental"
            | "Perl::OSType" | "Math::BigInt" | "threads" | "threads::shared"
    ) {
        return false;
    }
    let val = vm.heap.alloc_str(format!("<pragma:{}>", mod_name));
    vm.set_inc(inc_key, val);
    vm.heap.release(val);
    match mod_name {
        "base" | "parent" => {
            let pkg = vm.interner.intern(mod_name);
            register_native(vm, pkg, "import", base_or_parent_import, false);
        }
        "charnames" => {
            let pkg = vm.interner.intern("charnames");
            register_native(vm, pkg, "import", warnings_noop, false);
            register_native(vm, pkg, "viacode", charnames_viacode, false);
            register_native(vm, pkg, "vianame", charnames_vianame, false);
            register_native(vm, pkg, "string_vianame", charnames_string_vianame, false);
        }
        "overload" => {
            let pkg = vm.interner.intern("overload");
            register_native(vm, pkg, "import", overload_import, false);
            register_native(vm, pkg, "unimport", overload_unimport, false);
            register_native(vm, pkg, "constant", overload_constant, false);
            register_native(vm, pkg, "remove_constant", overload_remove_constant, false);
            register_native(vm, pkg, "Overloaded", overload_overloaded, false);
            register_native(vm, pkg, "StrVal", overload_strval, false);
            register_native(vm, pkg, "AddrRef", overload_addrref, false);
            register_native(vm, pkg, "Method", overload_method, false);
        }
        "attributes" => {
            let pkg = vm.interner.intern("attributes");
            register_native(vm, pkg, "get", attributes_get, false);
            register_native(vm, pkg, "reftype", su_reftype, false);
            register_native(vm, pkg, "import", attributes_import, false);
            register_native(vm, pkg, "bootstrap", warnings_noop, false);
            let ok_id = vm.get_global_array(pkg, SymId::EXPORT_OK);
            for nm in ["get", "reftype"] {
                let sv = vm.heap.alloc_str(nm.to_owned());
                if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(ok_id) {
                    arr.push(sv);
                }
            }
        }
        "Attribute::Handlers" => {
            let _ = vm.run_source_in_file(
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
            let _ = vm.run_source_in_file(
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
            let _ = vm.run_source_in_file(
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
            register_native(vm, thr_pkg, "_snapshot_state", threads_snapshot_state, false);
            register_native(vm, thr_pkg, "_restore_state", threads_restore_state, false);
            let pre_globs = snapshot_internal_plex_globs(vm);
            let _ = vm.run_source_in_file(
                r#"
                package threads;
                our $VERSION = '2.26';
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
                our $_IN_RESUMED = 0;
                our $_DRAINING = 0;
                our $_CREATE_CALLER = 'main';
                my $DEFAULT_STACK = 65536;
                my $EXIT_MODE = 'normal';
                my $STRINGIFY = 0;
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
                        my $caller = $_CREATE_CALLER || caller || 'main';
                        my $fq = ($entry =~ /::/) ? $entry : "${caller}::$entry";
                        no strict 'refs';
                        $code = \&{$fq} if defined &{$fq};
                    }

                    my $saved_curr = defined(&main::curr_test) ? main::curr_test() : undef;
                    $self->{code} = $code;
                    $self->{args} = \@args;
                    $self->{saved_curr} = $saved_curr;
                    $self->{pending} = 1;
                    $self->_run_self(0);
                    return $self;
                }

                our @PENDING;
                sub _drain_pending {
                    return if $_DRAINING;
                    local $_DRAINING = 1;
                    my @batch = splice(@PENDING, 0);
                    for my $t (@batch) {
                        $t->_run_self(1) if $t->{pending};
                    }
                }

                sub _run_self {
                    my ($self, $resumed) = @_;
                    return unless $self->{pending};
                    $self->{pending} = 0;
                    my $tid = $self->{tid};
                    my $ctx = $self->{ctx};
                    my $code = delete $self->{code};
                    my $args_ref = delete $self->{args};
                    my @args = $args_ref ? @$args_ref : ();
                    my $saved_curr = delete $self->{saved_curr};
                    my $prev_tid = $CUR_TID;
                    $CUR_TID = $tid;
                    local $_IN_RESUMED = $resumed ? 1 : 0;
                    threads::_snapshot_state($code, $self, \@args, $tid);
                    my $err;
                    if (!defined $code) {
                        $err = "Not a CODE reference\n";
                    } else {
                        local $@;
                        if ($ctx eq 'list') {
                            my @r = eval { $code->(@args) };
                            $err = $@ if defined($@) && $@ ne '';
                            $self->{res} = \@r;
                        } elsif ($ctx eq 'scalar') {
                            my $r = eval { $code->(@args) };
                            $err = $@ if defined($@) && $@ ne '';
                            $self->{res} = [ $r ];
                        } else {
                            eval { $code->(@args) };
                            $err = $@ if defined($@) && $@ ne '';
                            $self->{res} = [ undef ];
                        }
                    }
                    threads::_restore_state();
                    $CUR_TID = $prev_tid;
                    main::curr_test($saved_curr) if defined $saved_curr;

                    if (defined $err && $err ne '') {
                        if ($err =~ /\A__THREADS_DEFER__/) {
                            $self->{code} = $code;
                            $self->{args} = \@args;
                            $self->{saved_curr} = $saved_curr;
                            $self->{pending} = 1;
                            $self->{state} = 'running';
                            push @PENDING, $self;
                            return;
                        } elsif ($err =~ /\A__THREADS_EXIT__/) {
                            $self->{err} = undef;
                        } else {
                            $self->{err} = $err;
                            warn "Thread $tid terminated abnormally: $err";
                        }
                    }
                    $self->{state} = 'joinable';
                }

                sub async (&;@) {
                    unshift @_, 'threads';
                    return wantarray ? threads::create(@_) : defined(wantarray) ? scalar(threads::create(@_)) : do { threads::create(@_); return };
                }

                sub _join_impl {
                    my $self = shift;
                    $self->_run_self(1) if $self->{pending};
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
                    $self->_run_self(1) if $self->{pending};
                    $self->{detached} = 1;
                    $self->{state} = 'detached';
                    delete $THREADS{$self->{tid}};
                    return $self;
                }

                sub tid {
                    my $self = shift;
                    return ref($self) ? $self->{tid} : $CUR_TID;
                }

                sub self {
                    return $CUR_TID == 0 ? $MAIN_THR : ($THREADS{$CUR_TID} // $MAIN_THR);
                }

                sub list {
                    my ($class, $which) = @_;
                    $which = 0 unless defined $which;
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

                sub yield { return; }

                sub exit {
                    my ($self, $status) = @_;
                    my $mode = ref($self) ? ($self->{exit} // $EXIT_MODE) : $EXIT_MODE;
                    if ($CUR_TID != 0 || (defined $status && $status eq 'threads_only') || $mode eq 'threads_only') {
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
                    my $c = ref($self) ? $self->{ctx} : ($THREADS{$CUR_TID} ? $THREADS{$CUR_TID}{ctx} : 'scalar');
                    return $c eq 'list' ? 1 : $c eq 'scalar' ? '' : undef;
                }

                sub context {
                    my $self = shift;
                    return ref($self) ? $self->{ctx} : ($THREADS{$CUR_TID} ? $THREADS{$CUR_TID}{ctx} : 'scalar');
                }

                sub is_running  { (ref($_[0]) && $_[0]->{state} eq 'running') ? 1 : 0 }
                sub is_joinable { (ref($_[0]) && $_[0]->{state} eq 'joinable' && !$_[0]->{detached} && !$_[0]->{joined}) ? 1 : 0 }
                sub is_detached { (ref($_[0]) && $_[0]->{detached}) ? 1 : 0 }
                sub object      { my ($c, $tid) = @_; return undef unless defined $tid; return $tid == 0 ? $MAIN_THR : $THREADS{$tid}; }
                sub error       { ref($_[0]) ? $_[0]->{err} : undef }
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
            record_new_threads_internal_globs(vm, &pre_globs);
        }
        "threads::shared" => {
            let ts_pkg = vm.interner.intern("threads::shared");
            let pre_globs = snapshot_internal_plex_globs(vm);
            let _ = vm.run_source_in_file(
                r#"
                package threads::shared;
                require Scalar::Util;
                our $VERSION = '1.62';
                our @EXPORT = qw(share shared_clone is_shared cond_wait cond_timedwait cond_signal cond_broadcast bless lock);
                our $LOCKED = 0;

                sub import {
                    my $class = shift;
                    my $caller = caller;
                    my @syms = @_ ? @_ : @EXPORT;
                    no strict 'refs';
                    for my $s (@syms) {
                        next unless defined $s;
                        $s =~ s/^&//;
                        *{"${caller}::$s"} = \&{"threads::shared::$s"} if defined &{"threads::shared::$s"};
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
                        $copy = [ map { shared_clone($_) } @$item ];
                    } elsif ($rt eq 'HASH') {
                        $copy = { map { $_ => shared_clone($item->{$_}) } keys %$item };
                    } elsif ($rt eq 'SCALAR' || $rt eq 'REF') {
                        my $v = shared_clone($$item);
                        $copy = \$v;
                    } else {
                        $copy = $item;
                    }
                    CORE::bless($copy, $cls) if defined $cls;
                    threads::shared::_mark_shared($copy);
                    return $copy;
                }

                sub cond_wait (\[$@%];\[$@%]) {
                    my $lockvar = @_ >= 2 ? $_[1] : $_[0];
                    my $had_lock = threads::shared::_cond_unlock($lockvar);
                    if (defined(&threads::tid) && threads::tid() != 0 && !$threads::_IN_RESUMED) {
                        die "__THREADS_DEFER__\n";
                    }
                    threads::_drain_pending() if defined &threads::_drain_pending;
                    threads::shared::_cond_relock($lockvar, $had_lock) if $had_lock;
                    return 1;
                }
                sub cond_timedwait (\[$@%]$;\[$@%]) {
                    my $lockvar = @_ >= 3 ? $_[2] : $_[0];
                    my $had_lock = threads::shared::_cond_unlock($lockvar);
                    if (defined(&threads::tid) && threads::tid() != 0 && !$threads::_IN_RESUMED) {
                        die "__THREADS_DEFER__\n";
                    }
                    threads::_drain_pending() if defined &threads::_drain_pending;
                    threads::shared::_cond_relock($lockvar, $had_lock) if $had_lock;
                    return 1;
                }
                sub cond_signal (\[$@%]) { threads::_drain_pending() if defined &threads::_drain_pending; return 1; }
                sub cond_broadcast (\[$@%]) { threads::_drain_pending() if defined &threads::_drain_pending; return 1; }
                sub bless ($;$) {
                    my ($ref, $pkg) = @_;
                    $pkg = scalar caller unless defined $pkg;
                    return CORE::bless($ref, $pkg);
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
            register_native(vm, ts_pkg, "_lock_acquire", ts_lock_acquire, false);
            register_native(vm, ts_pkg, "_mark_shared", ts_mark_shared, false);
            register_native(vm, ts_pkg, "_lock_release", ts_lock_release, false);
            register_native(vm, ts_pkg, "_lock_count", ts_lock_count, false);
            register_native(vm, ts_pkg, "_cond_unlock", ts_cond_unlock, false);
            register_native(vm, ts_pkg, "_cond_relock", ts_cond_relock, false);
        }
        "Tie::Array" | "Tie::StdArray" => {
            let _ = vm.run_source_in_file(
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
            let _ = vm.run_source_in_file(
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
            let _ = vm.run_source_in_file(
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
            let _ = vm.run_source_in_file(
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
            let _ = vm.run_source_in_file(
                r#"
                package version::regex;
                our $STRICT_DECIMAL_VERSION = qr/(?:0|[1-9][0-9]*)(?:\.[0-9]+)?/;
                our $STRICT_DOTTED_DECIMAL_VERSION = qr/v(?:0|[1-9][0-9]*)(?:\.[0-9]{1,3}){2,}/;
                our $STRICT = qr/\A(?:$STRICT_DECIMAL_VERSION|$STRICT_DOTTED_DECIMAL_VERSION)\z/;
                our $LAX_DECIMAL_VERSION = qr/(?:[0-9]+(?:\.[0-9]*)?(?:_[0-9]+)?|\.[0-9]+(?:_[0-9]+)?)/;
                our $LAX_DOTTED_DECIMAL_VERSION = qr/(?:v[0-9]+(?:\.[0-9]+)*(?:_[0-9]+)?|[0-9]*(?:\.[0-9]+){2,}(?:_[0-9]+)?)/;
                our $LAX = qr/\A(?:undef|$LAX_DECIMAL_VERSION|$LAX_DOTTED_DECIMAL_VERSION)\z/;

                package version;
                use overload '""' => 'stringify', '0+' => 'numify', fallback => 1;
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
                sub parse { my ($c, $v) = @_; my $s = _validate_lax($v); bless { v => $s }, ref($c) || $c }
                sub new { my ($c, $v) = @_; my $s = _validate_lax($v); bless { v => $s }, ref($c) || $c }
                sub declare { my ($c, $v) = @_; my $s = _validate_lax($v); bless { v => $s }, ref($c) || $c }
                sub qv { my $v = @_ > 1 ? $_[1] : $_[0]; my $s = _validate_lax($v); bless { v => $s }, 'version' }
                sub numify { my $v = $_[0]->{v}; return $v eq 'undef' ? 0 : $v }
                sub stringify { $_[0]->{v} }
                1;
                "#,
                "<version.pm>",
                SymId::MAIN,
            );
        }
        "PerlIO" => {
            let _ = vm.run_source_in_file(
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
        "Errno" => {
            let _ = vm.run_source_in_file(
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
                sub EPERM () { 1 } sub ENOENT () { 2 } sub ESRCH () { 3 } sub EINTR () { 4 }
                sub EIO () { 5 } sub ENXIO () { 6 } sub E2BIG () { 7 } sub ENOEXEC () { 8 }
                sub EBADF () { 9 } sub ECHILD () { 10 }
                sub ENOMEM () { 12 } sub EACCES () { 13 } sub EFAULT () { 14 }
                sub EBUSY () { 16 } sub EEXIST () { 17 } sub EXDEV () { 18 }
                sub ENODEV () { 19 } sub ENOTDIR () { 20 } sub EISDIR () { 21 }
                sub EINVAL () { 22 } sub ENFILE () { 23 } sub EMFILE () { 24 }
                sub ENOTTY () { 25 } sub EFBIG () { 27 } sub ENOSPC () { 28 }
                sub ESPIPE () { 29 } sub EROFS () { 30 } sub EMLINK () { 31 }
                sub EPIPE () { 32 } sub EDOM () { 33 } sub ERANGE () { 34 }
                sub EAGAIN () { $^O eq 'darwin' ? 35 : 11 }
                sub EWOULDBLOCK () { $^O eq 'darwin' ? 35 : 11 }
                sub EADDRINUSE () { $^O eq 'darwin' ? 48 : 98 }
                sub EADDRNOTAVAIL () { $^O eq 'darwin' ? 49 : 99 }
                sub ECONNRESET () { $^O eq 'darwin' ? 54 : 104 }
                sub ETIMEDOUT () { $^O eq 'darwin' ? 60 : 110 }
                sub ECONNREFUSED () { $^O eq 'darwin' ? 61 : 111 }
                sub ELOOP () { $^O eq 'darwin' ? 62 : 40 }
                sub ENAMETOOLONG () { $^O eq 'darwin' ? 63 : 36 }
                sub ENOTEMPTY () { $^O eq 'darwin' ? 66 : 39 }
                sub ENOSYS () { $^O eq 'darwin' ? 78 : 38 }
                sub EOPNOTSUPP () { $^O eq 'darwin' ? 102 : 95 }
                1;
                "#,
                "<Errno.pm>",
                SymId::MAIN,
            );
            let errno_pkg = vm.interner.intern("Errno");
            register_native(vm, errno_pkg, "import", exporter_import, false);
        }
        "Perl::OSType" => {
            let _ = vm.run_source_in_file(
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
            register_native(vm, pkg, "import", exporter_import, false);
        }
        "experimental" => {
            let _ = vm.run_source_in_file(
                "package experimental; sub import { 1 } sub unimport { 1 } 1;",
                "<experimental.pm>",
                SymId::MAIN,
            );
        }
        "vmsish" => {
            let _ = vm.run_source_in_file(
                "package vmsish; sub import { 1 } sub unimport { 1 } 1;",
                "<vmsish.pm>",
                SymId::MAIN,
            );
        }
        "NEXT" => {
            let _ = vm.run_source_in_file("package NEXT; 1;", "<NEXT.pm>", SymId::MAIN);
        }
        _ => {}
    }
    true
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn read_inc_hook_source(vm: &mut Vm, ret_items: &[Value], _inc_key: &str) -> VmResult<String> {
    let mut out = String::new();
    let mut idx = 0usize;

    // 1. Optional leading scalar ref `\$prefix`
    if let Some(&first) = ret_items.get(idx) {
        if let Some(tid) = first.as_ref_target(&vm.heap) {
            match vm.heap.get(tid) {
                Some(HeapObj::ScalarCell(_)) => {
                    let v = vm.read_cell_maybe_tied(tid)?;
                    out.push_str(&v.to_perl_string(&vm.heap, &vm.interner));
                    vm.heap.release(v);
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

    // 2. Optional filehandle (`IoObj`, `Glob` with `io`, or ref to `Glob`/`IoObj`)
    let mut fh_lines: Option<Vec<String>> = None;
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
                let mut line = String::new();
                let got = match vm.heap.get_mut(io_id) {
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

    // 3. Optional generator or filter coderef (`Closure`, optionally followed by `$state`)
    if let Some(&item) = ret_items.get(idx) {
        let is_code = item
            .as_heap()
            .and_then(|id| vm.heap.get(id))
            .is_some_and(|o| matches!(o, HeapObj::Closure { .. }));
        if is_code {
            let topic_sym = vm.interner.intern("_");
            let state_opt = ret_items.get(idx + 1).copied();
            let saved_topic = vm.get_global_scalar(SymId::MAIN, topic_sym);
            vm.heap.retain(saved_topic);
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
                            vm.set_global_scalar(SymId::MAIN, topic_sym, saved_topic);
                            vm.heap.release(saved_topic);
                            return Err(e);
                        }
                    };
                    let keep = !rv.is_defined(&vm.heap) || rv.is_truthy(&vm.heap);
                    vm.heap.release(rv);
                    if keep {
                        let cur = vm.get_global_scalar(SymId::MAIN, topic_sym);
                        if cur.is_defined(&vm.heap) {
                            out.push_str(&cur.to_perl_string(&vm.heap, &vm.interner));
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
                            vm.set_global_scalar(SymId::MAIN, topic_sym, saved_topic);
                            vm.heap.release(saved_topic);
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
                        out.push_str(&cur.to_perl_string(&vm.heap, &vm.interner));
                    }
                }
            }
            vm.set_global_scalar(SymId::MAIN, topic_sym, saved_topic);
            vm.heap.release(saved_topic);
            return Ok(out);
        }
    }

    if let Some(lines) = fh_lines {
        for l in lines {
            out.push_str(&l);
        }
    } else if out.is_empty() && idx < ret_items.len() {
        // Fallback: plain string source
        if ret_items[idx].is_defined(&vm.heap) {
            out.push_str(&ret_items[idx].to_perl_string(&vm.heap, &vm.interner));
        }
    }
    Ok(out)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_mod,regular,pure_instructions")]
fn register_native_module(vm: &mut Vm, name: &str) -> bool {
    let pkg = vm.interner.intern(name);
    let matched = match name {
        "Exporter" => {
            register_native(vm, pkg, "import", exporter_import, false);
            true
        }
        "warnings" => {
            register_native(vm, pkg, "import", warnings_import, false);
            register_native(vm, pkg, "unimport", warnings_unimport, false);
            register_native(vm, pkg, "enabled", warnings_enabled, false);
            register_native(vm, pkg, "_enabled_at", warnings_enabled_at, false);
            register_native(vm, pkg, "warn", warnings_warn, false);
            register_native(vm, pkg, "warnif", warnings_warnif, false);
            true
        }
        "mro" => {
            register_native(vm, pkg, "import", mro_import, false);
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
            register_native(vm, pkg, "length", bytes_length, false);
            register_native(vm, pkg, "substr", bytes_substr, false);
            register_native(vm, pkg, "chr", bytes_chr, false);
            register_native(vm, pkg, "ord", bytes_ord, false);
            register_native(vm, pkg, "index", bytes_index, false);
            register_native(vm, pkg, "rindex", bytes_rindex, false);
            true
        }
        "Symbol" => {
            register_native(vm, pkg, "gensym", sym_gensym, true);
            register_native(vm, pkg, "ungensym", warnings_noop, true);
            register_native(vm, pkg, "qualify", sym_qualify, true);
            register_native(vm, pkg, "qualify_to_ref", sym_qualify_to_ref, true);
            register_native(vm, pkg, "geniosym", sym_geniosym, false);
            register_native(vm, pkg, "delete_package", sym_delete_package, false);
            let _ = vm.run_source_in_file(
                r#"
                package Symbol;
                our @EXPORT_OK = qw(delete_package geniosym);
                1;
                "#,
                "<Symbol.pm>",
                SymId::MAIN,
            );
            register_native(vm, pkg, "import", exporter_import, false);
            true
        }
        "UNIVERSAL" => {
            register_native(vm, pkg, "import", universal_import, false);
            register_native(vm, pkg, "VERSION", universal_version, false);
            true
        }
        "utf8" => {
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
            register_native(vm, pkg, "import", exporter_import, false);
            true
        }
        "re" => {
            vm.re_loaded = true;
            register_native(vm, pkg, "import", re_import, false);
            register_native(vm, pkg, "unimport", re_unimport, false);
            register_native(vm, pkg, "is_regexp", re_is_regexp, false);
            register_native(vm, pkg, "regexp_pattern", re_regexp_pattern, false);
            register_native(vm, pkg, "optimization", re_optimization, false);
            register_native(vm, pkg, "regmust", re_regmust, false);
            let ok_id = vm.get_global_array(pkg, SymId::EXPORT_OK);
            for nm in ["is_regexp", "regexp_pattern", "optimization", "regmust"] {
                let sv = vm.heap.alloc_str(nm.to_owned());
                if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(ok_id) {
                    arr.push(sv);
                }
            }
            true
        }
        "Hash::Util" => {
            register_native(vm, pkg, "import", exporter_import, false);
            register_native(vm, pkg, "_bucket_ratio", hash_util_bucket_ratio, false);
            register_native(vm, pkg, "_num_buckets", hash_util_num_buckets, false);
            register_native(vm, pkg, "_used_buckets", hash_util_used_buckets, false);
            register_native(vm, pkg, "_bucket_info", hash_util_bucket_info, false);
            register_native(vm, pkg, "lock_keys", hash_util_noop, false);
            register_native(vm, pkg, "unlock_keys", hash_util_noop, false);
            register_native(vm, pkg, "lock_hash", hash_util_noop, false);
            register_native(vm, pkg, "unlock_hash", hash_util_noop, false);
            register_native(vm, pkg, "lock_ref_keys", hash_util_noop, false);
            register_native(vm, pkg, "unlock_ref_keys", hash_util_noop, false);
            register_native(vm, pkg, "lock_hashref", hash_util_noop, false);
            register_native(vm, pkg, "unlock_hashref", hash_util_noop, false);
            register_native(vm, pkg, "lock_value", hash_util_noop, false);
            register_native(vm, pkg, "unlock_value", hash_util_noop, false);
            register_native(vm, pkg, "lock_ref_value", hash_util_noop, false);
            register_native(vm, pkg, "unlock_ref_value", hash_util_noop, false);
            let _ = vm.run_source_in_file(
                r#"
                package Hash::Util;
                no warnings 'prototype';
                our @EXPORT_OK = qw(
                    bucket_ratio num_buckets used_buckets bucket_info
                    bucket_array bucket_stats
                    lock_keys unlock_keys lock_hash unlock_hash
                    lock_ref_keys unlock_ref_keys lock_hashref unlock_hashref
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
                sub hash_seed () { "01234567" }
                sub hash_value ($;$) { my $s = $_[0] // ''; my $h = 0; for (unpack('C*', $s)) { $h = ($h * 33 + $_) & 0x7fffffff; } return $h; }
                sub hash_locked (\%) { 0 }
                sub hashref_locked ($) { 0 }
                sub hash_unlocked (\%) { 1 }
                sub hashref_unlocked ($) { 1 }
                sub lock_hash_recurse (\%) { $_[0] }
                sub unlock_hash_recurse (\%) { $_[0] }
                sub lock_hashref_recurse ($) { $_[0] }
                sub unlock_hashref_recurse ($) { $_[0] }
                sub all_keys (\%\@\@) { my ($h, $k, $p) = @_; @$k = keys %$h; @$p = (); return $h; }
                sub hidden_keys (\%) { () }
                sub legal_keys (\%) { keys %{$_[0]} }
                1;
                "#,
                "<Hash/Util.pm>",
                SymId::MAIN,
            );
            true
        }
        "Text::ParseWords" => {
            register_native(vm, pkg, "import", exporter_import, false);
            let _ = vm.run_source_in_file(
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
        "IO::Handle" | "IO::File" | "FileHandle" => {
            let _ = vm.run_source_in_file(
                r#"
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
                package IO::File;
                our @ISA = ('IO::Handle');
                sub _norm_mode {
                    my $m = shift;
                    return '<' unless defined $m;
                    my %cm = (
                        'r' => '<', 'rb' => '<', 'w' => '>', 'wb' => '>',
                        'a' => '>>', 'ab' => '>>', 'r+' => '+<', 'r+b' => '+<', 'rb+' => '+<',
                        'w+' => '+>', 'w+b' => '+>', 'wb+' => '+>', 'a+' => '+>>', 'a+b' => '+>>', 'ab+' => '+>>',
                    );
                    return $cm{$m} if exists $cm{$m};
                    if ($m =~ /^\d+$/) {
                        my $acc = $m & 3;
                        my $o_app = $^O eq 'darwin' ? 0x0008 : 0x0400;
                        my $o_trn = $^O eq 'darwin' ? 0x0400 : 0x0200;
                        if ($acc == 0) { return '<'; }
                        if ($acc == 1) { return ($m & $o_app) ? '>>' : '>'; }
                        return ($m & $o_app) ? '+>>' : (($m & $o_trn) ? '+>' : '+<');
                    }
                    return $m;
                }
                sub new {
                    my $c = shift;
                    my $fh;
                    if (@_ >= 2) { my $m = _norm_mode($_[1]); open($fh, $m, $_[0]) or return undef; }
                    elsif (@_ == 1) { open($fh, $_[0]) or return undef; }
                    else { return $c->SUPER::new(); }
                    return bless $fh, $c;
                }
                sub open {
                    my $self = shift;
                    if (@_ >= 2) { my $m = _norm_mode($_[1]); return open($self, $m, $_[0]); }
                    return open($self, $_[0]);
                }
                package FileHandle;
                our @ISA = ('IO::File');
                1;
                "#,
                "<IO/File.pm>",
                SymId::MAIN,
            );
            for m in ["IO/Handle.pm", "IO/File.pm", "FileHandle.pm"] {
                if !vm.has_inc(m) {
                    let v = vm.heap.alloc_str(format!("<native:{}>", m));
                    vm.set_inc(m, v);
                    vm.heap.release(v);
                }
            }
            true
        }
        "Tie::Hash::NamedCapture" => {
            let _ = vm.run_source_in_file(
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
            true
        }
        "Time::HiRes" => {
            register_native(vm, pkg, "time", hr_time, false);
            register_native(vm, pkg, "gettimeofday", hr_gettimeofday, false);
            register_native(vm, pkg, "tv_interval", hr_tv_interval, false);
            register_native(vm, pkg, "sleep", hr_sleep, false);
            register_native(vm, pkg, "usleep", hr_usleep, false);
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
            register_native(vm, pkg, "import", exporter_import, false);
            register_native(vm, pkg, "floor", posix_floor, true);
            register_native(vm, pkg, "ceil", posix_ceil, true);
            register_native(vm, pkg, "_exit", posix_exit, true);
            register_native(vm, pkg, "WIFEXITED", posix_wifexited, true);
            register_native(vm, pkg, "WEXITSTATUS", posix_wexitstatus, true);
            register_native(vm, pkg, "WIFSIGNALED", posix_wifsignaled, true);
            register_native(vm, pkg, "WTERMSIG", posix_wtermsig, true);
            register_native(vm, pkg, "WIFSTOPPED", posix_wifstopped, true);
            register_native(vm, pkg, "WSTOPSIG", posix_wstopsig, true);
            register_const(vm, pkg, "WNOHANG", Value::from_i48_unchecked(crate::platform::WNOHANG as i64), true);
            register_const(vm, pkg, "WUNTRACED", Value::from_i48_unchecked(2), true);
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
                #[cfg(target_os = "macos")]
                ("EAGAIN", 35),
                #[cfg(target_os = "macos")]
                ("EWOULDBLOCK", 35),
                #[cfg(target_os = "macos")]
                ("ENOSYS", 78),
                #[cfg(not(target_os = "macos"))]
                ("EAGAIN", 11),
                #[cfg(not(target_os = "macos"))]
                ("EWOULDBLOCK", 11),
                #[cfg(not(target_os = "macos"))]
                ("ENOSYS", 38),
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
            register_native(vm, pkg, "import", pragma_open_import, false);
            register_native(vm, pkg, "unimport", pragma_open_unimport, false);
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
            true
        }
        "File::Spec::Functions" => {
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
            register_export_tag(
                vm,
                pkg,
                "ALL",
                &[
                    "catfile", "catdir", "curdir", "updir", "rootdir", "devnull",
                    "file_name_is_absolute", "splitpath", "catpath", "splitdir",
                    "canonpath", "rel2abs", "abs2rel",
                ],
            );
            true
        }
        "File::Path" => {
            register_native(vm, pkg, "import", exporter_import, false);
            register_native(vm, pkg, "make_path", fp_make_path, false);
            register_native(vm, pkg, "remove_tree", fp_remove_tree, false);
            register_native(vm, pkg, "mkpath", fp_make_path, true);
            register_native(vm, pkg, "rmtree", fp_remove_tree, true);
            true
        }
        "Cwd" => {
            register_native(vm, pkg, "getcwd", cwd_getcwd, true);
            register_native(vm, pkg, "cwd", cwd_getcwd, true);
            register_native(vm, pkg, "fastgetcwd", cwd_getcwd, true);
            register_native(vm, pkg, "abs_path", cwd_abs_path, true);
            register_native(vm, pkg, "realpath", cwd_abs_path, true);
            true
        }
        "Data::Dumper" => {
            register_native(vm, pkg, "Dumper", dd_dumper, true);
            let _ = vm.run_source_in_file(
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
            let _ = vm.run_source_in_file(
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
            register_native(vm, pkg, "import", exporter_import, false);
            true
        }
        "deprecate" => {
            let _ = vm.run_source_in_file(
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
            register_native(vm, pkg, "import", exporter_import, false);
            #[cfg(target_os = "macos")]
            let sysv_consts: [(&str, i64); 21] = [
                ("IPC_PRIVATE", 0), ("IPC_CREAT", 512), ("IPC_EXCL", 1024), ("IPC_NOWAIT", 2048),
                ("IPC_RMID", 0), ("IPC_SET", 1), ("IPC_STAT", 2),
                ("S_IRUSR", 256), ("S_IWUSR", 128), ("S_IRWXU", 448),
                ("SETVAL", 8), ("GETVAL", 5), ("SETALL", 9), ("GETALL", 6),
                ("GETNCNT", 3), ("GETPID", 4), ("GETZCNT", 7),
                ("ENOSPC", 28), ("ENOSYS", 78), ("ENOMEM", 12), ("EACCES", 13),
            ];
            #[cfg(not(target_os = "macos"))]
            let sysv_consts: [(&str, i64); 21] = [
                ("IPC_PRIVATE", 0), ("IPC_CREAT", 512), ("IPC_EXCL", 1024), ("IPC_NOWAIT", 2048),
                ("IPC_RMID", 0), ("IPC_SET", 1), ("IPC_STAT", 2),
                ("S_IRUSR", 256), ("S_IWUSR", 128), ("S_IRWXU", 448),
                ("SETVAL", 16), ("GETVAL", 12), ("SETALL", 17), ("GETALL", 13),
                ("GETNCNT", 14), ("GETPID", 11), ("GETZCNT", 15),
                ("ENOSPC", 28), ("ENOSYS", 38), ("ENOMEM", 12), ("EACCES", 13),
            ];
            for (cname, cval) in sysv_consts {
                register_const(vm, pkg, cname, Value::from_i48_unchecked(cval), true);
            }
            true
        }
        "Config" | "Config_heavy.pl" => {
            let cfg_hash = vm.get_global_hash(pkg, SymId::MAIN);
            let _ = cfg_hash;
            let cfg_sym = vm.interner.intern("Config");
            let hid = vm.get_global_hash(pkg, cfg_sym);
            let osname = match std::env::consts::OS {
                "macos" => "darwin",
                "windows" => "MSWin32",
                other => other,
            };
            const CFG_KV: &str = "\
osvers=20.0.0\n\
path_sep=:\n\
exe_ext=\n\
_exe=\n\
ccflags=\n\
useperlio=define\n\
useithreads=define\n\
use64bitint=define\n\
use64bitall=define\n\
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
longsize=8\n\
intsize=4\n\
shortsize=2\n\
doublesize=8\n\
lseeksize=8\n\
nvsize=8\n\
ptrsize=8\n\
sizesize=8\n\
PERL_VERSION=34\n\
PERL_SUBVERSION=1\n\
ivtype=long\n\
uvtype=unsigned long\n\
nvtype=double\n\
byteorder=12345678\n\
version=5.34.1\n\
extensions=B Fcntl IO File/Glob POSIX List/Util Scalar/Util Time/HiRes Cwd Digest/MD5 Digest/SHA MIME/Base64 Storable Encode Data/Dumper Socket IPC/SysV Devel/Peek Filter/Util/Call threads threads/shared\n\
sig_name=ZERO HUP INT QUIT ILL TRAP ABRT EMT FPE KILL BUS SEGV SYS PIPE ALRM TERM IOT\n\
sig_num=0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 6";
            for (k, v) in [("osname", osname), ("archname", std::env::consts::ARCH), ("myuname", osname)] {
                let val = vm.heap.alloc_str_slice(v);
                if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                    m.insert(k.to_owned(), val);
                }
            }
            for line in CFG_KV.split('\n') {
                if let Some((k, v)) = line.split_once('=') {
                    let val = vm.heap.alloc_str_slice(v);
                    if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                        m.insert(k.to_owned(), val);
                    }
                }
            }
            #[cfg(target_os = "macos")]
            {
                let val = vm.heap.alloc_str_slice("define");
                if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                    m.insert("usensgetexecutablepath".to_owned(), val);
                }
            }
            #[cfg(target_os = "linux")]
            {
                let val = vm.heap.alloc_str_slice("define");
                if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                    m.insert("d_procselfexe".to_owned(), val);
                }
            }
            register_native(vm, pkg, "import", config_import, false);
            register_native(vm, pkg, "non_bincompat_options", config_non_bincompat, false);
            true
        }
        "Test::More" => {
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
            let max_cp_sym = vm.interner.intern("MAX_CP");
            vm.set_global_scalar(pkg, max_cp_sym, Value::from_i48_unchecked(0x10FFFF));
            let ok_id = vm.get_global_array(pkg, SymId::EXPORT_OK);
            for nm in ["UnicodeVersion", "prop_invmap", "all_casefolds"] {
                let sv = vm.heap.alloc_str(nm.to_owned());
                if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(ok_id) {
                    arr.push(sv);
                }
            }
            true
        }
        "Encode" => {
            register_native(vm, pkg, "decode", encode_decode, true);
            register_native(vm, pkg, "encode", encode_encode, true);
            register_native(vm, pkg, "decode_utf8", encode_decode_utf8, true);
            register_native(vm, pkg, "encode_utf8", encode_encode_utf8, true);
            register_native(vm, pkg, "is_utf8", encode_is_utf8, true);
            register_native(vm, pkg, "_utf8_on", encode_utf8_on, true);
            register_native(vm, pkg, "_utf8_off", encode_utf8_off, true);
            true
        }
        _ => false,
    }
}

// =========================================================================
// Exporter
// =========================================================================

fn exporter_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() {
        return Ok(Value::ONE);
    }
    let from_name = args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
    let from_pkg = vm.interner.intern(&from_name);
    let cur_pkg = vm.current_package();
    let to_pkg = if cur_pkg == from_pkg {
        vm.caller_package()
    } else {
        cur_pkg
    };
    export_symbols(vm, from_pkg, to_pkg, &args[1..]);
    Ok(Value::ONE)
}

// =========================================================================
// Scalar::Util
// =========================================================================

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn su_refaddr(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(t) = v.as_blessable_or_target(&vm.heap) else {
        return Ok(Value::UNDEF);
    };
    Ok(Value::from_i48_unchecked(t.0 as i64 + 0x1000_0000))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn su_write_slot(vm: &mut Vm, slot_v: Value, new_val: Value) {
    let Some(id) = slot_v.as_heap() else {
        return;
    };
    match vm.heap.get(id) {
        Some(HeapObj::ScalarCell(_)) => {
            vm.heap.cell_set(id, new_val);
        }
        Some(HeapObj::LvalueElem { container, key, is_hash }) => {
            let container = *container;
            let key = *key;
            let is_hash = *is_hash;
            if is_hash {
                let ks = key.to_perl_string(&vm.heap, &vm.interner).into_owned();
                vm.heap.retain(new_val);
                let old = if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(container) {
                    m.insert(ks, new_val)
                } else {
                    vm.heap.release(new_val);
                    None
                };
                if let Some(ov) = old {
                    vm.heap.release(ov);
                }
            } else {
                if matches!(vm.heap.get(container), Some(HeapObj::ScalarCell(_))) {
                    vm.heap.cell_set(container, new_val);
                    return;
                }
                let mut idx = key.to_i64(&vm.heap);
                vm.heap.retain(new_val);
                let old = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(container) {
                    if idx < 0 {
                        idx += arr.len() as i64;
                    }
                    if idx >= 0 {
                        let u = idx as usize;
                        if u >= arr.len() {
                            arr.resize(u + 1, Value::UNDEF);
                        }
                        let prev = arr[u];
                        arr[u] = new_val;
                        Some(prev)
                    } else {
                        vm.heap.release(new_val);
                        None
                    }
                } else {
                    vm.heap.release(new_val);
                    None
                };
                if let Some(ov) = old {
                    vm.heap.release(ov);
                }
            }
        }
        _ => {}
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
pub fn native_wants_lvalue(f: NativeFn) -> bool {
    let p = f as usize;
    p == (su_weaken as NativeFn) as usize
        || p == (su_isweak as NativeFn) as usize
        || p == (su_unweaken as NativeFn) as usize
        || p == (encode_utf8_on as NativeFn) as usize
        || p == (encode_utf8_off as NativeFn) as usize
        || p == (utf8_upgrade as NativeFn) as usize
        || p == (utf8_downgrade as NativeFn) as usize
        || p == (utf8_encode as NativeFn) as usize
        || p == (utf8_decode as NativeFn) as usize
        || p == (ts_share as NativeFn) as usize
        || p == (ts_is_shared as NativeFn) as usize
        || p == (ts_lock as NativeFn) as usize
        || p == (ts_lock_acquire as NativeFn) as usize
        || p == (ts_lock_release as NativeFn) as usize
        || p == (ts_lock_count as NativeFn) as usize
        || p == (ts_cond_unlock as NativeFn) as usize
        || p == (ts_cond_relock as NativeFn) as usize
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn su_weaken(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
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
        let weak_v = vm.heap.alloc_weak_ref(target);
        su_write_slot(vm, v, weak_v);
        vm.heap.release(weak_v);
    }
    Ok(Value::UNDEF)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn su_unweaken(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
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
        su_write_slot(vm, v, strong_v);
        vm.heap.release(strong_v);
    }
    Ok(Value::UNDEF)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn su_looks_like_number(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let ok = args
        .first()
        .map(|v| v.looks_like_number(&vm.heap))
        .unwrap_or(false);
    Ok(if ok { Value::ONE } else { vm.heap.alloc_str(String::new()) })
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn su_dualvar(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let num = args.first().map(|v| v.to_f64(&vm.heap)).unwrap_or(0.0);
    let iv = args.first().and_then(|v| v.as_exact_int(&vm.heap));
    let str_val = args
        .get(1)
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let id = vm.heap.alloc(HeapObj::DualVar { num, iv, str_val });
    Ok(Value::from_heap(id))
}

// =========================================================================
// List::Util
// =========================================================================

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_min(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((&first, rest)) = args.split_first() else { return Ok(Value::UNDEF); };
    let mut best = first;
    let mut best_n = first.to_f64(&vm.heap);
    for &v in rest {
        let n = v.to_f64(&vm.heap);
        if n < best_n { best = v; best_n = n; }
    }
    vm.heap.retain(best);
    Ok(best)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_max(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((&first, rest)) = args.split_first() else { return Ok(Value::UNDEF); };
    let mut best = first;
    let mut best_n = first.to_f64(&vm.heap);
    for &v in rest {
        let n = v.to_f64(&vm.heap);
        if n > best_n { best = v; best_n = n; }
    }
    vm.heap.retain(best);
    Ok(best)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_minstr(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((&first, rest)) = args.split_first() else { return Ok(Value::UNDEF); };
    let mut best = first;
    let mut best_s = first.to_perl_string(&vm.heap, &vm.interner).into_owned();
    for &v in rest {
        let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if s < best_s { best = v; best_s = s; }
    }
    vm.heap.retain(best);
    Ok(best)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_maxstr(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((&first, rest)) = args.split_first() else { return Ok(Value::UNDEF); };
    let mut best = first;
    let mut best_s = first.to_perl_string(&vm.heap, &vm.interner).into_owned();
    for &v in rest {
        let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if s > best_s { best = v; best_s = s; }
    }
    vm.heap.retain(best);
    Ok(best)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_sum(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() { return Ok(Value::UNDEF); }
    let mut s = 0.0;
    for v in args { s += v.to_f64(&vm.heap); }
    Ok(vm.num_to_value(s))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_sum0(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut s = 0.0;
    for v in args { s += v.to_f64(&vm.heap); }
    Ok(vm.num_to_value(s))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_first(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() { return Ok(Value::UNDEF); }
    let cb = args[0];
    for &item in &args[1..] {
        vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, item);
        let r = vm.call_value(cb, Vec::new(), Context::Scalar)?;
        if r.is_truthy(&vm.heap) {
            vm.heap.retain(item);
            return Ok(item);
        }
    }
    Ok(Value::UNDEF)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_any(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() { return Ok(Value::ZERO); }
    let cb = args[0];
    for &item in &args[1..] {
        vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, item);
        let r = vm.call_value(cb, Vec::new(), Context::Scalar)?;
        if r.is_truthy(&vm.heap) {
            return Ok(Value::ONE);
        }
    }
    Ok(vm.heap.alloc_str(String::new()))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_all(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() { return Ok(Value::ONE); }
    let cb = args[0];
    for &item in &args[1..] {
        vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, item);
        let r = vm.call_value(cb, Vec::new(), Context::Scalar)?;
        if !r.is_truthy(&vm.heap) {
            return Ok(vm.heap.alloc_str(String::new()));
        }
    }
    Ok(Value::ONE)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_none(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() { return Ok(Value::ONE); }
    let cb = args[0];
    for &item in &args[1..] {
        vm.set_global_scalar(SymId::MAIN, SymId::UNDERSCORE, item);
        let r = vm.call_value(cb, Vec::new(), Context::Scalar)?;
        if r.is_truthy(&vm.heap) {
            return Ok(vm.heap.alloc_str(String::new()));
        }
    }
    Ok(Value::ONE)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_uniq(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let mut seen = rustc_hash::FxHashSet::default();
    let mut out = Vec::new();
    for v in args {
        let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_uniqnum(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let mut seen = rustc_hash::FxHashSet::default();
    let mut out = Vec::new();
    for v in args {
        let bits = v.to_f64(&vm.heap).to_bits();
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lu_reduce(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let cb = args[0];
    let mut acc = args[1];
    for &item in &args[2..] {
        vm.set_global_scalar(SymId::MAIN, SymId::A, acc);
        vm.set_global_scalar(SymId::MAIN, SymId::B, item);
        acc = vm.call_value(cb, Vec::new(), Context::Scalar)?;
    }
    Ok(acc)
}

// =========================================================================
// Time::HiRes & POSIX
// =========================================================================

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn hr_time(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let t = crate::platform::unix_time_secs_f64();
    Ok(Value::from_f64(t))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn hr_sleep(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let secs = args.first().map(|v| v.to_f64(&vm.heap)).unwrap_or(0.0);
    crate::platform::sleep_secs(secs);
    Ok(Value::from_f64(secs))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fcntl_s_imode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mode = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    Ok(Value::from_i48_unchecked(mode & 0o7777))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fcntl_s_ifmt(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if let Some(v) = args.first() {
        Ok(Value::from_i48_unchecked(v.to_i64(&vm.heap) & 0o170000))
    } else {
        Ok(Value::from_i48_unchecked(0o170000))
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn hr_usleep(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let us = args.first().map(|v| v.to_f64(&vm.heap)).unwrap_or(0.0);
    if us > 0.0 {
        crate::platform::sleep_secs(us / 1_000_000.0);
    }
    Ok(Value::from_f64(us))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn posix_floor(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let n = args.first().map(|v| v.to_f64(&vm.heap)).unwrap_or(0.0).floor();
    Ok(vm.num_to_value(n))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn posix_ceil(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let n = args.first().map(|v| v.to_f64(&vm.heap)).unwrap_or(0.0).ceil();
    Ok(vm.num_to_value(n))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn posix_exit(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let code = args.first().map(|v| v.to_i64(&vm.heap) as i32).unwrap_or(0);
    vm.heap.flush_all_io();
    let _ = std::io::Write::flush(&mut std::io::stdout());
    let _ = std::io::Write::flush(&mut std::io::stderr());
    crate::platform::os_flush_stdio();
    #[cfg(unix)]
    unsafe {
        extern "C" {
            fn _exit(status: i32) -> !;
        }
        _exit(code);
    }
    #[cfg(not(unix))]
    std::process::exit(code);
}

thread_local! {
    static POSIX_CTYPE_LOCALE: std::cell::RefCell<String> = std::cell::RefCell::new("C".to_owned());
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn posix_setlocale(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cat = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    let loc = args.get(1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned());
    match loc {
        None => {
            let cur = POSIX_CTYPE_LOCALE.with(|c| c.borrow().clone());
            Ok(vm.heap.alloc_str(cur))
        }
        Some(ref s) if s.is_empty() || s == "C" || s == "POSIX" || s == "C.UTF-8" => {
            let new_loc = if s.is_empty() { "C".to_owned() } else { s.clone() };
            if cat == 0 || cat == 2 {
                let is_utf8 = new_loc.eq_ignore_ascii_case("C.UTF-8");
                crate::regex_engine::set_locale_is_utf8(is_utf8);
                POSIX_CTYPE_LOCALE.with(|c| *c.borrow_mut() = new_loc.clone());
            }
            Ok(vm.heap.alloc_str(new_loc))
        }
        Some(_) => Ok(Value::UNDEF),
    }
}

// =========================================================================
// Native Zero-Intermediate-Alloc JSON Codec
// =========================================================================

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn json_new(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let pkg_name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_else(|| "JSON".to_owned());
    let pkg = vm.interner.intern(&pkg_name);
    let hid = vm.heap.alloc(HeapObj::Hash(PerlHash::new()));
    vm.heap.set_blessed(hid, Some(pkg));
    let r = vm.heap.alloc_ref(hid);
    vm.heap.release_id(hid);
    Ok(r)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn json_chain_self(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    vm.heap.retain(v);
    Ok(v)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn json_chain_canonical(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_v) = args.first() else { return Ok(Value::UNDEF); };
    let flag = args.get(1).map(|v| v.is_truthy(&vm.heap)).unwrap_or(true);
    if let Some(id) = self_v.as_ref_target(&vm.heap) {
        if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(id) {
            m.insert("canonical".to_owned(), Value::from_bool(flag));
        }
    }
    vm.heap.retain(self_v);
    Ok(self_v)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn json_chain_pretty(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&self_v) = args.first() else { return Ok(Value::UNDEF); };
    let flag = args.get(1).map(|v| v.is_truthy(&vm.heap)).unwrap_or(true);
    if let Some(id) = self_v.as_ref_target(&vm.heap) {
        if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(id) {
            m.insert("pretty".to_owned(), Value::from_bool(flag));
        }
    }
    vm.heap.retain(self_v);
    Ok(self_v)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn json_encode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let mut out = String::with_capacity(1024);
    write_json(vm, v, &mut out, false, false, 0);
    Ok(vm.heap.alloc_str(out))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn json_obj_encode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let self_v = args.first().copied().unwrap_or(Value::UNDEF);
    let val = args.get(1).copied().unwrap_or(Value::UNDEF);
    let (canonical, pretty) = if let Some(id) = self_v.as_ref_target(&vm.heap) {
        if let Some(HeapObj::Hash(m)) = vm.heap.get(id) {
            (
                m.get("canonical").map(|v| v.is_truthy(&vm.heap)).unwrap_or(false),
                m.get("pretty").map(|v| v.is_truthy(&vm.heap)).unwrap_or(false),
            )
        } else {
            (false, false)
        }
    } else {
        (false, false)
    };
    let mut out = String::with_capacity(1024);
    write_json(vm, val, &mut out, canonical, pretty, 0);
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
    out.push_str(unsafe { std::str::from_utf8_unchecked(&buf[pos..20]) });
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn write_json(vm: &Vm, v: Value, out: &mut String, canonical: bool, pretty: bool, depth: usize) {
    if v.is_undef() {
        out.push_str("null");
        return;
    }
    if let Some((b, l)) = v.as_small_str() {
        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
        write_json_str(s, out);
        return;
    }
    if let Some(i) = v.as_inline_int() {
        push_i64_dec(i, out);
        return;
    }
    if let Some(f) = v.as_float() {
        out.push_str(&crate::value::format_perl_float(f));
        return;
    }
    if let Some(id) = v.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::BigInt(i)) => {
                use std::fmt::Write as _;
                let _ = write!(out, "{}", i);
            }
            Some(HeapObj::ScalarCell(inner)) => write_json(vm, *inner, out, canonical, pretty, depth),
            Some(HeapObj::Str(s)) | Some(HeapObj::DualVar { str_val: s, .. }) => write_json_str(s, out),
            Some(HeapObj::Ref(t)) => write_json_container(vm, *t, out, canonical, pretty, depth),
            Some(HeapObj::WeakRef(t, g)) if vm.heap.is_alive_gen(*t, *g) => {
                write_json_container(vm, *t, out, canonical, pretty, depth);
            }
            _ => out.push_str("null"),
        }
    }
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn write_json_container(vm: &Vm, id: crate::gc::GcId, out: &mut String, canonical: bool, pretty: bool, depth: usize) {
    match vm.heap.get(id) {
        Some(HeapObj::Array(arr)) => {
            out.push('[');
            for (i, &item) in arr.iter().enumerate() {
                if i > 0 { out.push(','); }
                if pretty {
                    out.push('\n');
                    for _ in 0..depth + 1 { out.push_str("   "); }
                }
                write_json(vm, item, out, canonical, pretty, depth + 1);
            }
            if pretty && !arr.is_empty() {
                out.push('\n');
                for _ in 0..depth { out.push_str("   "); }
            }
            out.push(']');
        }
        Some(HeapObj::Hash(map)) => {
            out.push('{');
            if canonical {
                let mut entries = map.entries_vec();
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (i, (k, val)) in entries.iter().enumerate() {
                    if i > 0 { out.push(','); }
                    if pretty {
                        out.push('\n');
                        for _ in 0..depth + 1 { out.push_str("   "); }
                    }
                    write_json_str(k, out);
                    out.push(':');
                    if pretty { out.push(' '); }
                    write_json(vm, *val, out, canonical, pretty, depth + 1);
                }
                if pretty && !entries.is_empty() {
                    out.push('\n');
                    for _ in 0..depth { out.push_str("   "); }
                }
            } else {
                let mut count = 0usize;
                map.for_each_str_entry(|k, val| {
                    if count > 0 { out.push(','); }
                    count += 1;
                    if pretty {
                        out.push('\n');
                        for _ in 0..depth + 1 { out.push_str("   "); }
                    }
                    write_json_str(k, out);
                    out.push(':');
                    if pretty { out.push(' '); }
                    write_json(vm, val, out, false, pretty, depth + 1);
                });
                if pretty && count > 0 {
                    out.push('\n');
                    for _ in 0..depth { out.push_str("   "); }
                }
            }
            out.push('}');
        }
        _ => out.push_str("null"),
    }
}

#[inline]
fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut last = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if b < 0x20 || b == b'"' || b == b'\\' {
            if i > last {
                out.push_str(&s[last..i]);
            }
            match b {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                b'\n' => out.push_str("\\n"),
                b'\r' => out.push_str("\\r"),
                b'\t' => out.push_str("\\t"),
                0x08 => out.push_str("\\b"),
                0x0c => out.push_str("\\f"),
                other => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    let esc = [
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX[(other >> 4) as usize],
                        HEX[(other & 0x0f) as usize],
                    ];
                    out.push_str(unsafe { std::str::from_utf8_unchecked(&esc) });
                }
            }
            last = i + 1;
        }
    }
    if last < bytes.len() {
        out.push_str(&s[last..]);
    }
    out.push('"');
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn json_decode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let mut p = JsonParser { bytes: s.as_bytes(), pos: 0 };
    p.parse_value(vm)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn json_obj_decode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args.get(1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let mut p = JsonParser { bytes: s.as_bytes(), pos: 0 };
    p.parse_value(vm)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn parse_value(&mut self, vm: &mut Vm) -> VmResult<Value> {
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err("malformed JSON string".to_owned());
        }
        match self.bytes[self.pos] {
            b'"' => {
                let s = self.parse_string()?;
                Ok(vm.heap.alloc_str(s))
            }
            b'{' => {
                self.pos += 1;
                let mut map = FxHashMap::default();
                self.skip_ws();
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
                    self.pos += 1;
                } else {
                    loop {
                        self.skip_ws();
                        let k = self.parse_string()?;
                        self.skip_ws();
                        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                            return Err("expected ':' in JSON object".to_owned());
                        }
                        self.pos += 1;
                        let v = self.parse_value(vm)?;
                        map.insert(k, v);
                        self.skip_ws();
                        if self.pos < self.bytes.len() && self.bytes[self.pos] == b',' {
                            self.pos += 1;
                        } else if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
                            self.pos += 1;
                            break;
                        } else {
                            return Err("expected ',' or '}' in JSON object".to_owned());
                        }
                    }
                }
                let hid = vm.heap.alloc(HeapObj::Hash(PerlHash::from_fx_map(map)));
                let r = vm.heap.alloc_ref(hid);
                vm.heap.release_id(hid);
                Ok(r)
            }
            b'[' => {
                self.pos += 1;
                let mut arr = Vec::new();
                self.skip_ws();
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                    self.pos += 1;
                } else {
                    loop {
                        let v = self.parse_value(vm)?;
                        arr.push(v);
                        self.skip_ws();
                        if self.pos < self.bytes.len() && self.bytes[self.pos] == b',' {
                            self.pos += 1;
                        } else if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
                            self.pos += 1;
                            break;
                        } else {
                            return Err("expected ',' or ']' in JSON array".to_owned());
                        }
                    }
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
                        return Ok(Value::from_i64(i, &mut vm.heap));
                    }
                }
                let f = ns.parse::<f64>().map_err(|_| format!("invalid JSON number: {}", ns))?;
                Ok(Value::from_f64(f))
            }
        }
    }

    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
    fn parse_string(&mut self) -> VmResult<String> {
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err("expected '\"' in JSON".to_owned());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn carp_warn(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut m = String::new();
    for a in args {
        m.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
    }
    let msg = vm.err_at_cur(&m);
    vm.write_stderr(msg.as_bytes())?;
    Ok(Value::ONE)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn carp_die(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut m = String::new();
    for a in args {
        m.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
    }
    Err(vm.err_at_cur(&m))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fb_basename(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let p = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let base = Path::new(&p)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(vm.heap.alloc_str(base))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fb_dirname(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let p = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let dir = Path::new(&p)
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".".to_owned());
    Ok(vm.heap.alloc_str(dir))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fs_catfile(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut pb = std::path::PathBuf::new();
    for (i, a) in args.iter().enumerate() {
        if i == 0 {
            let s = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
            if s == "File::Spec" { continue; }
            pb.push(s);
        } else {
            pb.push(a.to_perl_string(&vm.heap, &vm.interner).into_owned());
        }
    }
    Ok(vm.heap.alloc_str(pb.to_string_lossy().into_owned()))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fs_curdir(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(vm.heap.alloc_str_slice("."))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fs_updir(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(vm.heap.alloc_str_slice(".."))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fs_devnull(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    #[cfg(windows)]
    let dn = "nul";
    #[cfg(not(windows))]
    let dn = "/dev/null";
    Ok(vm.heap.alloc_str_slice(dn))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fs_is_abs(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let s = args
        .get(idx)
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    Ok(if std::path::Path::new(&s).is_absolute() {
        Value::ONE
    } else {
        Value::ZERO
    })
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fs_splitpath(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let s = args
        .get(idx)
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let no_file = args.get(idx + 1).is_some_and(|v| v.is_truthy(&vm.heap));
    let (dir, file) = if no_file {
        (s, String::new())
    } else if let Some(pos) = s.rfind('/') {
        (s[..=pos].to_owned(), s[pos + 1..].to_owned())
    } else {
        (String::new(), s)
    };
    let v0 = vm.heap.alloc_str_slice("");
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fs_catpath(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let vol = args.get(idx).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let dir = args.get(idx + 1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let file = args.get(idx + 2).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let mut out = String::new();
    out.push_str(&vol);
    out.push_str(&dir);
    if !dir.is_empty() && !dir.ends_with('/') && !file.is_empty() {
        out.push('/');
    }
    out.push_str(&file);
    Ok(vm.heap.alloc_str(out))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fs_rootdir(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(vm.heap.alloc_str_slice("/"))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fs_splitdir(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let s = args
        .get(idx)
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fs_canonpath(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let s = args
        .get(idx)
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    if s.is_empty() {
        return Ok(vm.heap.alloc_str(String::new()));
    }
    let mut out = String::with_capacity(s.len());
    let mut prev_slash = false;
    for ch in s.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    Ok(vm.heap.alloc_str(out))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fs_rel2abs(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let path = args
        .get(idx)
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    if path.starts_with('/') {
        return Ok(vm.heap.alloc_str(path));
    }
    let base = if let Some(b) = args.get(idx + 1) {
        if b.is_undef() {
            std::env::current_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| ".".to_owned())
        } else {
            b.to_perl_string(&vm.heap, &vm.interner).into_owned()
        }
    } else {
        std::env::current_dir()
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
    Ok(vm.heap.alloc_str(joined))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fs_abs2rel(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let idx = if args
        .first()
        .is_some_and(|v| v.to_perl_string(&vm.heap, &vm.interner) == "File::Spec")
    {
        1
    } else {
        0
    };
    let path = args
        .get(idx)
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let base = if let Some(b) = args.get(idx + 1) {
        if b.is_undef() {
            std::env::current_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| ".".to_owned())
        } else {
            b.to_perl_string(&vm.heap, &vm.interner).into_owned()
        }
    } else {
        std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| ".".to_owned())
    };
    let p_clean = path.trim_end_matches('/');
    let b_clean = base.trim_end_matches('/');
    let out = if p_clean == b_clean {
        ".".to_owned()
    } else if let Some(rest) = p_clean.strip_prefix(&format!("{}/", b_clean)) {
        rest.to_owned()
    } else {
        path
    };
    Ok(vm.heap.alloc_str(out))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn config_non_bincompat(vm: &mut Vm, _args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_written = true;
        Ok(Value::ZERO)
    } else {
        Ok(Value::ZERO)
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fp_make_path(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut n = 0i64;
    for a in args {
        let p = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if fs::create_dir_all(&p).is_ok() { n += 1; }
    }
    Ok(Value::from_i48_unchecked(n))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn fp_remove_tree(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut n = 0i64;
    for a in args {
        let p = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if fs::remove_dir_all(&p).is_ok() { n += 1; }
    }
    Ok(Value::from_i48_unchecked(n))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn cwd_getcwd(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(vm.heap.alloc_str(s))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn cwd_abs_path(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let p = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_else(|| ".".to_owned());
    match fs::canonicalize(&p) {
        Ok(c) => Ok(vm.heap.alloc_str(c.to_string_lossy().into_owned())),
        Err(_) => Ok(Value::UNDEF),
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn dd_dumper(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut out = String::new();
    for (i, &v) in args.iter().enumerate() {
        out.push_str(&format!("$VAR{} = ", i + 1));
        format_dump(vm, v, &mut out, 0);
        out.push_str(";\n");
    }
    Ok(vm.heap.alloc_str(out))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn format_dump(vm: &Vm, v: Value, out: &mut String, indent: usize) {
    if v.is_undef() {
        out.push_str("undef");
        return;
    }
    if let Some((b, l)) = v.as_small_str() {
        let s = unsafe { std::str::from_utf8_unchecked(&b[..l]) };
        out.push('\'');
        out.push_str(&s.replace('\\', "\\\\").replace('\'', "\\'"));
        out.push('\'');
        return;
    }
    if let Some(i) = v.as_inline_int() {
        out.push_str(&i.to_string());
        return;
    }
    if let Some(f) = v.as_float() {
        out.push_str(&crate::value::format_perl_float(f));
        return;
    }
    if let Some(id) = v.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::Str(s)) => {
                out.push('\'');
                out.push_str(&s.replace('\\', "\\\\").replace('\'', "\\'"));
                out.push('\'');
            }
            Some(HeapObj::BigInt(i)) => out.push_str(&i.to_string()),
            Some(HeapObj::ScalarCell(inner)) => format_dump(vm, *inner, out, indent),
            Some(HeapObj::Ref(t)) => {
                let pad = "  ".repeat(indent + 1);
                let end_pad = "  ".repeat(indent);
                match vm.heap.get(*t) {
                    Some(HeapObj::Array(a)) => {
                        out.push_str("[\n");
                        for &item in a {
                            out.push_str(&pad);
                            format_dump(vm, item, out, indent + 1);
                            out.push_str(",\n");
                        }
                        out.push_str(&end_pad);
                        out.push(']');
                    }
                    Some(HeapObj::Hash(m)) => {
                        let mut entries = m.entries_vec();
                        entries.sort_by(|a, b| a.0.cmp(&b.0));
                        out.push_str("{\n");
                        for (k, val) in entries {
                            out.push_str(&pad);
                            out.push('\'');
                            out.push_str(&k);
                            out.push_str("' => ");
                            format_dump(vm, val, out, indent + 1);
                            out.push_str(",\n");
                        }
                        out.push_str(&end_pad);
                        out.push('}');
                    }
                    _ => out.push_str(&v.to_perl_string(&vm.heap, &vm.interner)),
                }
            }
            _ => out.push_str(&v.to_perl_string(&vm.heap, &vm.interner)),
        }
    }
}

// =========================================================================
// Test::More (classic TAP output!)
// =========================================================================

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn utf8_cell_str(vm: &mut Vm, v: Value) -> VmResult<String> {
    if let Some(id) = v.as_heap() {
        if matches!(vm.heap.get(id), Some(HeapObj::ScalarCell(_))) {
            let rv = vm.read_cell_maybe_tied(id)?;
            let s = rv.to_perl_string(&vm.heap, &vm.interner).into_owned();
            vm.heap.release(rv);
            return Ok(s);
        }
        if matches!(vm.heap.get(id), Some(HeapObj::LvalueElem { .. })) {
            let rv = su_read_slot(vm, v);
            return Ok(rv.to_perl_string(&vm.heap, &vm.interner).into_owned());
        }
    }
    Ok(v.to_perl_string(&vm.heap, &vm.interner).into_owned())
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
            Some(HeapObj::LvalueElem { .. }) => {
                su_write_slot(vm, target_v, nv);
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn utf8_upgrade(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let s = utf8_cell_str(vm, v)?;
    let byte_len = s.len() as i64;
    if v.as_heap().is_some() {
        let sid = vm.heap.alloc(HeapObj::Str(s));
        if let Some(slot) = vm.heap.slot_mut(sid) {
            slot.header.ascii_state = 2;
        }
        let nv = Value::from_heap(sid);
        mark_utf8_str_val(vm, nv);
        utf8_write_back(vm, v, nv)?;
        vm.heap.release(nv);
    }
    Ok(Value::from_i48_unchecked(byte_len))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn utf8_downgrade(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let fail_ok = args.get(1).copied().map(|x| x.is_truthy(&vm.heap)).unwrap_or(false);
    let s = utf8_cell_str(vm, v)?;
    if s.chars().all(|c| (c as u32) <= 0xFF) {
        if v.as_heap().is_some() {
            let is_ascii = s.is_ascii();
            let sid = vm.heap.alloc(HeapObj::Str(s));
            if let Some(slot) = vm.heap.slot_mut(sid) {
                slot.header.ascii_state = if is_ascii { 1 } else { 3 };
            }
            let nv = Value::from_heap(sid);
            utf8_write_back(vm, v, nv)?;
            vm.heap.release(nv);
        }
        Ok(Value::ONE)
    } else if fail_ok {
        Ok(Value::FALSE)
    } else {
        Err("Wide character in subroutine entry\n".to_owned())
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn utf8_encode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let s = utf8_cell_str(vm, v)?;
    let encoded: String = s.as_bytes().iter().map(|&b| b as char).collect();
    if v.as_heap().is_some() {
        let nv = vm.heap.alloc_str(encoded);
        utf8_write_back(vm, v, nv)?;
        vm.heap.release(nv);
    }
    Ok(Value::UNDEF)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn utf8_decode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let s = utf8_cell_str(vm, v)?;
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
                    val
                } else {
                    vm.heap.alloc_str(decoded)
                };
                utf8_write_back(vm, v, nv)?;
                vm.heap.release(nv);
            }
            Ok(Value::ONE)
        }
        Err(_) => Ok(Value::FALSE),
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn utf8_true(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    Ok(if is_utf8_flagged(vm, v) {
        Value::ONE
    } else {
        Value::FALSE
    })
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn utf8_valid(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ONE)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn config_import(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let from_pkg = vm.interner.intern("Config");
    let to_pkg = vm.caller_package();
    let cfg_sym = vm.interner.intern("Config");
    let src_hid = vm.get_global_hash(from_pkg, cfg_sym);
    let dst_hid = vm.get_global_hash(to_pkg, cfg_sym);
    let pairs: Vec<(String, Value)> = match vm.heap.get(src_hid) {
        Some(HeapObj::Hash(m)) => m.entries_vec(),
        _ => Vec::new(),
    };
    for (k, v) in pairs {
        vm.heap.retain(v);
        if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(dst_hid) {
            m.insert(k, v);
        }
    }
    Ok(Value::ONE)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_ok(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let ok = args.first().map(|v| v.is_truthy(&vm.heap)).unwrap_or(false);
    let name = args.get(1).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    tm_emit(vm, ok, &name)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_isnt(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let got = args.first().copied().unwrap_or(Value::UNDEF);
    let exp = args.get(1).copied().unwrap_or(Value::UNDEF);
    let name = args.get(2).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let ok = got.to_perl_string(&vm.heap, &vm.interner) != exp.to_perl_string(&vm.heap, &vm.interner);
    tm_emit(vm, ok, &name)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_like(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let got = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let rx_v = args.get(1).copied().unwrap_or(Value::UNDEF);
    let name = args.get(2).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let matched = if let Some(id) = rx_v.as_heap().filter(|id| matches!(vm.heap.get(*id), Some(HeapObj::Regex(_)))) {
        let rx = match vm.heap.get(id) {
            Some(HeapObj::Regex(r)) => r.clone(),
            _ => unreachable!(),
        };
        rx.find_from(&got, 0).is_some()
    } else {
        let pat = rx_v.to_perl_string(&vm.heap, &vm.interner).into_owned();
        vm.regex_cache
            .get_or_compile(&pat, crate::regex_engine::RegexFlags::default())
            .map(|r| r.find_from(&got, 0).is_some())
            .unwrap_or(false)
    };
    tm_emit(vm, matched, &name)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_unlike(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let got = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let rx_v = args.get(1).copied().unwrap_or(Value::UNDEF);
    let name = args.get(2).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let matched = if let Some(id) = rx_v.as_heap().filter(|id| matches!(vm.heap.get(*id), Some(HeapObj::Regex(_)))) {
        let rx = match vm.heap.get(id) {
            Some(HeapObj::Regex(r)) => r.clone(),
            _ => unreachable!(),
        };
        rx.find_from(&got, 0).is_some()
    } else {
        let pat = rx_v.to_perl_string(&vm.heap, &vm.interner).into_owned();
        vm.regex_cache
            .get_or_compile(&pat, crate::regex_engine::RegexFlags::default())
            .map(|r| r.find_from(&got, 0).is_some())
            .unwrap_or(false)
    };
    tm_emit(vm, !matched, &name)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn deep_eq(vm: &Vm, a: Value, b: Value) -> bool {
    if a == b { return true; }
    match (a.as_ref_target(&vm.heap), b.as_ref_target(&vm.heap)) {
        (Some(ta), Some(tb)) => match (vm.heap.get(ta), vm.heap.get(tb)) {
            (Some(HeapObj::Array(aa)), Some(HeapObj::Array(ab))) => {
                aa.len() == ab.len() && aa.iter().zip(ab.iter()).all(|(&x, &y)| deep_eq(vm, x, y))
            }
            (Some(HeapObj::Hash(ha)), Some(HeapObj::Hash(hb))) => {
                ha.len() == hb.len()
                    && ha.entries_vec().iter().all(|(k, v)| hb.get_str(k).map(|bv| deep_eq(vm, *v, bv)).unwrap_or(false))
            }
            _ => false,
        },
        (None, None) => a.to_perl_string(&vm.heap, &vm.interner) == b.to_perl_string(&vm.heap, &vm.interner),
        _ => false,
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_is_deeply(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let a = args.first().copied().unwrap_or(Value::UNDEF);
    let b = args.get(1).copied().unwrap_or(Value::UNDEF);
    let name = args.get(2).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let ok = deep_eq(vm, a, b);
    tm_emit(vm, ok, &name)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_done_testing(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if vm.tap_planned.is_none() {
        let n = vm.tap_count;
        vm.tap_planned = Some(n);
        vm.write_to_handle(None, format!("1..{}\n", n).as_bytes())?;
    }
    Ok(Value::ONE)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_pass(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    tm_emit(vm, true, &name)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_fail(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    tm_emit(vm, false, &name)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_diag(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut m = String::from("# ");
    for a in args {
        m.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
    }
    m.push('\n');
    let _ = std::io::Write::write_all(&mut std::io::stderr(), m.as_bytes());
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn warnings_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cats = if args.len() > 1 { Some(&args[1..]) } else { None };
    apply_warnings_reserved_hint(vm, false, cats);
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn warnings_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cats = if args.len() > 1 { Some(&args[1..]) } else { None };
    apply_warnings_reserved_hint(vm, true, cats);
    Ok(Value::ONE)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn warnings_noop(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn warnings_enabled(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cat = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_else(|| "all".to_owned());
    let mask = effective_caller_warnings_mask(vm, 0);
    if cat == "reserved" {
        let on = (mask & warn_flags::SYNTAX) != 0
            && vm.current_frame_hint_str("__perlrs_no_warn_reserved").is_none()
            && vm.get_live_hint_str("__perlrs_no_warn_reserved").is_none();
        return Ok(if on { Value::ONE } else { Value::FALSE });
    }
    let bits = crate::bytecode::warn_flags::from_category(&cat);
    Ok(if (mask & bits) != 0 { Value::ONE } else { Value::FALSE })
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn warnings_enabled_at(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let cat = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_else(|| "all".to_owned());
    let depth = args.get(1).map(|v| v.to_i64(&vm.heap).max(0) as usize).unwrap_or(0);
    let mask = effective_caller_warnings_mask(vm, depth);
    if cat == "reserved" {
        let on = (mask & warn_flags::SYNTAX) != 0
            && vm.current_frame_hint_str("__perlrs_no_warn_reserved").is_none()
            && vm.get_live_hint_str("__perlrs_no_warn_reserved").is_none();
        return Ok(if on { Value::ONE } else { Value::FALSE });
    }
    let bits = crate::bytecode::warn_flags::from_category(&cat);
    Ok(if (mask & bits) != 0 { Value::ONE } else { Value::FALSE })
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn warnings_warnif(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let _ = (vm, args, ctx);
    Ok(Value::ONE)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn mro_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let caller = vm.caller_package();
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn mro_invalidate(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    vm.bump_isa_epoch();
    Ok(Value::ONE)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn val_bytes_for_bytes_pragma(vm: &Vm, v: Value) -> Vec<u8> {
    let u = is_utf8_flagged(vm, v);
    let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
    perl_str_to_raw_bytes(&s, u)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn bytes_length(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args
        .first()
        .copied()
        .unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
    if !v.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    let len = val_bytes_for_bytes_pragma(vm, v).len() as i64;
    Ok(Value::from_i48_unchecked(len))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn bytes_substr(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let mut raw = val_bytes_for_bytes_pragma(vm, args[0]);
    let total = raw.len() as i64;
    let mut off = args[1].to_i64(&vm.heap);
    if off < 0 {
        off = (total + off).max(0);
    }
    let start = (off as usize).min(raw.len());
    let end = if args.len() >= 3 && args[2].is_defined(&vm.heap) {
        let len = args[2].to_i64(&vm.heap);
        if len < 0 {
            (total + len).max(start as i64) as usize
        } else {
            (start as i64 + len).min(total) as usize
        }
    } else {
        raw.len()
    };
    let slice = raw[start..end.max(start)].to_vec();
    if args.len() >= 4 {
        let repl_bytes = val_bytes_for_bytes_pragma(vm, args[3]);
        raw.splice(start..end.max(start), repl_bytes);
        let new_s = raw_bytes_to_perl_str(&raw);
        if let Some(id) = args[0].as_heap() {
            match vm.heap.get(id) {
                Some(HeapObj::Str(_)) => {
                    if let Some(HeapObj::Str(ref mut existing)) = vm.heap.get_mut(id) {
                        *existing = new_s;
                    }
                }
                Some(HeapObj::ScalarCell(_)) => {
                    let nv = vm.heap.alloc_str(new_s);
                    vm.heap.cell_set(id, nv);
                    vm.heap.release(nv);
                }
                _ => {}
            }
        }
    }
    Ok(vm.heap.alloc_str(raw_bytes_to_perl_str(&slice)))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn bytes_chr(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let code = args
        .first()
        .copied()
        .unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE))
        .to_i64(&vm.heap);
    let b = (code & 0xFF) as u8;
    Ok(vm.heap.alloc_str((b as char).to_string()))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn bytes_ord(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args
        .first()
        .copied()
        .unwrap_or_else(|| vm.get_global_scalar(SymId::MAIN, SymId::UNDERSCORE));
    if !v.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    let raw = val_bytes_for_bytes_pragma(vm, v);
    Ok(Value::from_i48_unchecked(raw.first().copied().unwrap_or(0) as i64))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn bytes_index(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::from_i48_unchecked(-1));
    }
    let hay = val_bytes_for_bytes_pragma(vm, args[0]);
    let needle = val_bytes_for_bytes_pragma(vm, args[1]);
    let pos = args
        .get(2)
        .map(|v| v.to_i64(&vm.heap).max(0) as usize)
        .unwrap_or(0)
        .min(hay.len());
    if needle.is_empty() {
        return Ok(Value::from_i48_unchecked(pos as i64));
    }
    match hay[pos..].windows(needle.len()).position(|w| w == needle.as_slice()) {
        Some(rel) => Ok(Value::from_i48_unchecked((pos + rel) as i64)),
        None => Ok(Value::from_i48_unchecked(-1)),
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn bytes_rindex(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::from_i48_unchecked(-1));
    }
    let hay = val_bytes_for_bytes_pragma(vm, args[0]);
    let needle = val_bytes_for_bytes_pragma(vm, args[1]);
    let limit = args.get(2).map(|v| v.to_i64(&vm.heap).max(0) as usize);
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn sym_gensym(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let seq = GENSYM_SEQ.fetch_add(1, Ordering::Relaxed);
    let pkg = vm.interner.intern("Symbol");
    let name = vm.interner.intern(&format!("GEN{}", seq));
    let io_id = vm.heap.alloc_io(IoObj::from_in_memory_read(Vec::new()));
    let gid = vm.heap.alloc(HeapObj::Glob(GlobObj {
        package: pkg,
        name,
        io: Some(io_id),
        ..Default::default()
    }));
    let r = vm.heap.alloc_ref(gid);
    vm.heap.release_id(gid);
    Ok(r)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
    let (pkg_name, sym_name) = if let Some(idx) = name.rfind("::") {
        let p = &name[..idx];
        let s = &name[idx + 2..];
        (if p.is_empty() { "main".to_owned() } else { p.to_owned() }, s.to_owned())
    } else {
        let pkg = args
            .get(1)
            .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
            .unwrap_or_else(|| vm.interner.resolve(vm.caller_package()).to_owned());
        (pkg, name)
    };
    let pkg_sym = vm.interner.intern(&pkg_name);
    let sym = vm.interner.intern(&sym_name);
    let gid = vm.get_or_create_glob(pkg_sym, sym);
    Ok(vm.heap.alloc_ref(gid))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn sym_delete_package(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let pkg_raw = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let pkg_clean = pkg_raw.trim_end_matches("::");
    if pkg_clean.is_empty() || pkg_clean == "main" {
        return Ok(Value::UNDEF);
    }
    let stash_name = format!("{}::", pkg_clean);
    let stash_sym = vm.interner.intern(&stash_name);
    if let Some(hid) = vm.get_global_hash_opt(SymId::MAIN, stash_sym) {
        let old = if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
            Some(std::mem::replace(m, PerlHash::new()))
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
            .unwrap_or_else(|| vm.interner.resolve(vm.caller_package()).to_owned());
        Ok(vm.heap.alloc_str(format!("{}::{}", pkg, name)))
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn posix_wifexited(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let st = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    Ok(if (st & 0x7f) == 0 { Value::ONE } else { Value::ZERO })
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn posix_wexitstatus(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let st = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    Ok(Value::from_i48_unchecked((st >> 8) & 0xff))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn posix_wifsignaled(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let st = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    let sig = st & 0x7f;
    Ok(if sig != 0 && sig != 0x7f { Value::ONE } else { Value::ZERO })
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn posix_wtermsig(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let st = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    Ok(Value::from_i48_unchecked(st & 0x7f))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn posix_wifstopped(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let st = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    Ok(if (st & 0xff) == 0x7f { Value::ONE } else { Value::ZERO })
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn posix_wstopsig(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let st = args.first().map(|v| v.to_i64(&vm.heap)).unwrap_or(0);
    Ok(Value::from_i48_unchecked((st >> 8) & 0xff))
}

// =========================================================================
// Socket, IO::Socket::INET, IO::Socket::UNIX
// =========================================================================

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn parse_ipv4_host(host: &str) -> Option<[u8; 4]> {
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
        if let Ok(addrs) = (h, 0u16).to_socket_addrs() {
            for sa in addrs {
                if let std::net::SocketAddr::V4(v4) = sa {
                    return Some(v4.ip().octets());
                }
            }
        }
    }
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn sock_inet_aton(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(host_v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let host = host_v.to_perl_string(&vm.heap, &vm.interner).into_owned();
    match parse_ipv4_host(&host) {
        Some(oct) => Ok(vm.heap.alloc_str(raw_bytes_to_perl_str(&oct))),
        None => Ok(Value::UNDEF),
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn sock_inet_ntoa(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
    let b = perl_str_to_raw_bytes(&s, false);
    if b.len() < 4 {
        return Ok(Value::UNDEF);
    }
    Ok(vm.heap.alloc_str(format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn sock_pack_in(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() < 2 {
        return Ok(Value::UNDEF);
    }
    let port = args[0].to_i64(&vm.heap) as u16;
    let s = args[1].to_perl_string(&vm.heap, &vm.interner).into_owned();
    let b = perl_str_to_raw_bytes(&s, false);
    let ip = if b.len() >= 4 {
        [b[0], b[1], b[2], b[3]]
    } else {
        [0, 0, 0, 0]
    };
    let packed = pack_sockaddr_in_bytes(port, ip);
    Ok(vm.heap.alloc_str(raw_bytes_to_perl_str(&packed)))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn sock_unpack_in(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let Some(v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn sock_sockaddr_in(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    if args.len() >= 2 {
        sock_pack_in(vm, args, ctx)
    } else {
        sock_unpack_in(vm, args, ctx)
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn sock_pack_un(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let path = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let packed = pack_sockaddr_un_bytes(&path);
    Ok(vm.heap.alloc_str(raw_bytes_to_perl_str(&packed)))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn sock_unpack_un(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
    let b = perl_str_to_raw_bytes(&s, false);
    match unpack_sockaddr_un_bytes(&b) {
        Some(p) => Ok(vm.heap.alloc_str(p)),
        None => Ok(Value::UNDEF),
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn sock_sockaddr_un(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let s = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    if s.len() >= 2 && s.as_bytes()[0] <= 128 && s.contains('\0') {
        sock_unpack_un(vm, args, ctx)
    } else {
        sock_pack_un(vm, args, ctx)
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn split_host_port(spec: &str) -> (String, Option<u16>) {
    if let Some((h, p)) = spec.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_owned(), Some(port));
        }
    }
    (spec.to_owned(), None)
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn wrap_blessed_io(vm: &mut Vm, pkg_name: &str, io: IoObj) -> Value {
    let io_id = vm.heap.alloc_io(io);
    let pkg = vm.interner.intern(pkg_name);
    vm.heap.set_blessed(io_id, Some(pkg));
    let r = vm.heap.alloc_ref(io_id);
    vm.heap.release_id(io_id);
    r
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
            let spec = rest[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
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
                        let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
                        let (h, p) = split_host_port(&s);
                        local_addr = Some(h);
                        if p.is_some() && local_port.is_none() {
                            local_port = p;
                        }
                    }
                    "LocalPort" => {
                        local_port = Some(v.to_i64(&vm.heap).max(0) as u16);
                    }
                    "PeerAddr" | "PeerHost" => {
                        let s = v.to_perl_string(&vm.heap, &vm.interner).into_owned();
                        let (h, p) = split_host_port(&s);
                        peer_addr = Some(h);
                        if p.is_some() && peer_port.is_none() {
                            peer_port = p;
                        }
                    }
                    "PeerPort" => {
                        peer_port = Some(v.to_i64(&vm.heap).max(0) as u16);
                    }
                    "Listen" => {
                        if v.is_defined(&vm.heap) {
                            listen = Some(v.to_i64(&vm.heap));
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
            let ip = parse_ipv4_host(&host).unwrap_or([0, 0, 0, 0]);
            let port = local_port.unwrap_or(0);
            match TcpListener::bind((Ipv4Addr::from(ip), port)) {
                Ok(listener) => Ok(wrap_blessed_io(vm, &cls, IoObj::from_tcp_listener(listener))),
                Err(e) => {
                    set_os_errno(vm, e.raw_os_error().unwrap_or(98));
                    Ok(Value::UNDEF)
                }
            }
        } else {
            let host = peer_addr.unwrap_or_else(|| "127.0.0.1".to_owned());
            let port = peer_port.unwrap_or(0);
            let connect_res = if let Some(ip) = parse_ipv4_host(&host) {
                TcpStream::connect((Ipv4Addr::from(ip), port))
            } else {
                TcpStream::connect((host.as_str(), port))
            };
            match connect_res {
                Ok(stream) => {
                    Ok(wrap_blessed_io(vm, &cls, IoObj::from_tcp_stream(stream)))
                }
                Err(e) => {
                    set_os_errno(vm, e.raw_os_error().unwrap_or(111));
                    Ok(Value::UNDEF)
                }
            }
        }
    }
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn io_inet_sockport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((port, _)) = args.first().and_then(|&v| io_inet_addr(vm, v, false)) else {
        return Ok(Value::UNDEF);
    };
    Ok(Value::from_i48_unchecked(port as i64))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn io_inet_sockhost(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((_, host)) = args.first().and_then(|&v| io_inet_addr(vm, v, false)) else {
        return Ok(Value::UNDEF);
    };
    Ok(vm.heap.alloc_str(host))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn io_inet_peerport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((port, _)) = args.first().and_then(|&v| io_inet_addr(vm, v, true)) else {
        return Ok(Value::UNDEF);
    };
    Ok(Value::from_i48_unchecked(port as i64))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn io_inet_peerhost(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some((_, host)) = args.first().and_then(|&v| io_inet_addr(vm, v, true)) else {
        return Ok(Value::UNDEF);
    };
    Ok(vm.heap.alloc_str(host))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn io_inet_connected(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let ok = args
        .first()
        .and_then(|&v| io_inet_addr(vm, v, true))
        .is_some();
    Ok(if ok { Value::ONE } else { Value::UNDEF })
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
            peer = Some(rest[0].to_perl_string(&vm.heap, &vm.interner).into_owned());
        } else {
            let mut i = 0;
            while i + 1 < rest.len() {
                let k = rest[i].to_perl_string(&vm.heap, &vm.interner).into_owned();
                let v = rest[i + 1];
                match k.as_str() {
                    "Local" => local = Some(v.to_perl_string(&vm.heap, &vm.interner).into_owned()),
                    "Peer" => peer = Some(v.to_perl_string(&vm.heap, &vm.interner).into_owned()),
                    "Listen" => {
                        if v.is_defined(&vm.heap) {
                            listen = Some(v.to_i64(&vm.heap));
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
            match UnixListener::bind(&path) {
                Ok(listener) => {
                    let mut io = IoObj::from_unix_listener(listener);
                    io.name = path;
                    Ok(wrap_blessed_io(vm, &cls, io))
                }
                Err(e) => {
                    set_os_errno(vm, e.raw_os_error().unwrap_or(2));
                    Ok(Value::UNDEF)
                }
            }
        } else {
            let path = peer.unwrap_or_default();
            match UnixStream::connect(&path) {
                Ok(stream) => {
                    let mut io = IoObj::from_unix_stream(stream);
                    io.name = path;
                    Ok(wrap_blessed_io(vm, &cls, io))
                }
                Err(e) => {
                    set_os_errno(vm, e.raw_os_error().unwrap_or(111));
                    Ok(Value::UNDEF)
                }
            }
        }
    }
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
            let _ = crate::platform::os_set_nonblock(fd, nonblock);
        }
        Ok(Value::ONE)
    }
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn devel_peek_dump(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let val = args.first().copied().unwrap_or(Value::UNDEF);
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn file_temp_tempdir(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let pid = std::process::id();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("perlrs_tmp_{}_{}", pid, seq));
    let _ = std::fs::create_dir_all(&dir);
    let s = dir.to_string_lossy().into_owned();
    Ok(vm.heap.alloc_str(s))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn file_temp_tempfile(vm: &mut Vm, _args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let pid = std::process::id();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("perlrs_tmpf_{}_{}", pid, seq));
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .map_err(|e| format!("File::Temp::tempfile failed: {}", e))?;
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
pub fn ensure_perlio_layer_nowarnings(vm: &mut Vm) {
    let p = vm.interner.intern("PerlIO::Layer");
    let s = vm.interner.intern("NoWarnings");
    if vm.find_sub_in_pkg(p, s).is_none() {
        register_native(vm, p, "NoWarnings", perlio_layer_nowarnings, false);
    }
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn perlio_layer_nowarnings(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn pragma_open_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut i = 1usize;
    let mut set_std = false;
    let mut in_layer: Option<String> = None;
    let mut out_layer: Option<String> = None;
    while i < args.len() {
        let key = args[i].to_perl_string(&vm.heap, &vm.interner).into_owned();
        if key == ":std" {
            set_std = true;
            i += 1;
        } else if matches!(key.as_str(), "IN" | "OUT" | "IO") && i + 1 < args.len() {
            let val = args[i + 1].to_perl_string(&vm.heap, &vm.interner).into_owned();
            if key == "IN" || key == "IO" {
                vm.set_live_hint_str("open<", Some(&val));
                in_layer = Some(val.clone());
            }
            if key == "OUT" || key == "IO" {
                vm.set_live_hint_str("open>", Some(&val));
                out_layer = Some(val);
            }
            i += 2;
        } else if key.starts_with(':') {
            vm.set_live_hint_str("open<", Some(&key));
            vm.set_live_hint_str("open>", Some(&key));
            in_layer = Some(key.clone());
            out_layer = Some(key);
            i += 1;
        } else {
            i += 1;
        }
    }
    if set_std {
        if let Some(ref l) = in_layer.or_else(|| vm.get_live_hint_str("open<")) {
            let sym = vm.interner.intern("STDIN");
            if let Some(id) = vm.get_std_io(sym) {
                if let Some(HeapObj::Io(io)) = vm.heap.get_mut(id) {
                    let _ = io.binmode_layer(l);
                }
            }
        }
        if let Some(ref l) = out_layer.or_else(|| vm.get_live_hint_str("open>")) {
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
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn pragma_open_unimport(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    vm.set_live_hint_str("open<", None);
    vm.set_live_hint_str("open>", None);
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_require_ok(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let m = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let caller = vm.caller_package();
    let ok = load_module(vm, &m, false, None, caller).is_ok();
    tm_emit(vm, ok, &format!("require '{}'", m))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_use_ok(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let m = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned())
        .unwrap_or_default();
    let caller = vm.caller_package();
    let imp = if args.len() > 1 { Some(args[1..].to_vec()) } else { None };
    let ok = load_module(vm, &m, false, imp, caller).is_ok();
    tm_emit(vm, ok, &format!("use '{}'", m))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_eq_array(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let a = args.first().copied().unwrap_or(Value::UNDEF);
    let b = args.get(1).copied().unwrap_or(Value::UNDEF);
    Ok(Value::from_bool(deep_eq(vm, a, b)))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn tm_eq_hash(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let a = args.first().copied().unwrap_or(Value::UNDEF);
    let b = args.get(1).copied().unwrap_or(Value::UNDEF);
    Ok(Value::from_bool(deep_eq(vm, a, b)))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn encode_decode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let enc = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).to_ascii_lowercase())
        .unwrap_or_default();
    let Some(&val) = args.get(1) else {
        return Ok(Value::UNDEF);
    };
    if !val.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    let s = val.to_perl_string(&vm.heap, &vm.interner).into_owned();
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn encode_encode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let enc = args
        .first()
        .map(|v| v.to_perl_string(&vm.heap, &vm.interner).to_ascii_lowercase())
        .unwrap_or_default();
    let Some(&val) = args.get(1) else {
        return Ok(Value::UNDEF);
    };
    if !val.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    let s = val.to_perl_string(&vm.heap, &vm.interner).into_owned();
    let out = if enc == "utf-8" || enc == "utf8" || enc == "utf-8-strict" {
        s.as_bytes().iter().map(|&b| b as char).collect()
    } else {
        s
    };
    Ok(vm.heap.alloc_str(out))
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn encode_decode_utf8(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let mut a = vec![vm.heap.alloc_str_slice("UTF-8")];
    if let Some(&v) = args.first() {
        a.push(v);
    }
    let res = encode_decode(vm, a.clone(), ctx);
    vm.heap.release(a[0]);
    res
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn encode_encode_utf8(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let mut a = vec![vm.heap.alloc_str_slice("UTF-8")];
    if let Some(&v) = args.first() {
        a.push(v);
    }
    let res = encode_encode(vm, a.clone(), ctx);
    vm.heap.release(a[0]);
    res
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn encode_is_utf8(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    Ok(Value::from_bool(is_utf8_flagged(vm, v)))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn hash_util_noop(_vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(args.first().copied().unwrap_or(Value::UNDEF))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn encode_utf8_on(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    if !v.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    let cur = su_read_slot(vm, v);
    if !cur.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    let was_utf8 = is_utf8_flagged(vm, cur);
    let s = cur.to_perl_string(&vm.heap, &vm.interner).into_owned();
    let on_str = if !was_utf8 && !s.is_ascii() {
        let raw = perl_str_to_raw_bytes(&s, false);
        match String::from_utf8(raw) {
            Ok(decoded) => decoded,
            Err(_) => s,
        }
    } else {
        s
    };
    let sid = vm.heap.alloc(HeapObj::Str(on_str));
    if let Some(slot) = vm.heap.slot_mut(sid) {
        slot.header.ascii_state = 2;
    }
    let nv = Value::from_heap(sid);
    mark_utf8_str_val(vm, nv);
    if let Some(cid) = utf8_cell_target(vm, v) {
        vm.write_cell_maybe_tied(cid, nv)?;
        vm.heap.release(nv);
    } else if v.as_heap().and_then(|id| vm.heap.get(id)).is_some_and(|o| matches!(o, HeapObj::LvalueElem { .. })) {
        su_write_slot(vm, v, nv);
        vm.heap.release(nv);
    } else {
        vm.heap.release(nv);
        mark_utf8_str_val(vm, cur);
    }
    Ok(if was_utf8 { Value::ONE } else { Value::FALSE })
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn encode_utf8_off(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    if !v.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    let cur = su_read_slot(vm, v);
    if !cur.is_defined(&vm.heap) {
        return Ok(Value::UNDEF);
    }
    let was_utf8 = is_utf8_flagged(vm, cur);
    if let Some(id) = cur.as_heap() {
        let vm_addr = vm as *const Vm as usize;
        let gen = vm.heap.slot_gen(id);
        UTF8_FLAGGED.with(|set| {
            set.borrow_mut().remove(&(vm_addr, id.0, gen));
        });
    }
    let s = cur.to_perl_string(&vm.heap, &vm.interner).into_owned();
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
    if let Some(cid) = utf8_cell_target(vm, v) {
        vm.write_cell_maybe_tied(cid, nv)?;
        vm.heap.release(nv);
    } else if v.as_heap().and_then(|id| vm.heap.get(id)).is_some_and(|o| matches!(o, HeapObj::LvalueElem { .. })) {
        su_write_slot(vm, v, nv);
        vm.heap.release(nv);
    } else {
        vm.heap.release(nv);
    }
    Ok(if was_utf8 { Value::ONE } else { Value::FALSE })
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
pub(crate) fn titlecase_char_string(c: char) -> String {
    match c {
        '\u{01C4}' | '\u{01C5}' | '\u{01C6}' => "\u{01C5}".to_owned(),
        '\u{01C7}' | '\u{01C8}' | '\u{01C9}' => "\u{01C8}".to_owned(),
        '\u{01CA}' | '\u{01CB}' | '\u{01CC}' => "\u{01CB}".to_owned(),
        '\u{01F1}' | '\u{01F2}' | '\u{01F3}' => "\u{01F2}".to_owned(),
        _ => c.to_uppercase().to_string(),
    }
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn ucd_unicode_version(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(vm.heap.alloc_str("15.1.0".to_owned()))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
        let ehid = vm.heap.alloc(HeapObj::Hash(entry));
        let eref = vm.heap.alloc_ref(ehid);
        vm.heap.release_id(ehid);
        top.insert(cp.to_string(), eref);
    }
    let hid = vm.heap.alloc(HeapObj::Hash(top));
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn read_inc_array(vm: &mut Vm) -> VmResult<Vec<Value>> {
    let Some(inc_id) = vm.get_global_array_opt(SymId::MAIN, SymId::INC) else {
        return Ok(Vec::new());
    };
    if let Some(tie_obj) = vm.tied_arrays.get_live(inc_id, &vm.heap) {
        vm.heap.retain(tie_obj);
        let sz_res = call_tied_inc_method(vm, tie_obj, "FETCHSIZE", &[]);
        let sz = match sz_res {
            Ok(Some(v)) => {
                let n = v.to_i64(&vm.heap).max(0) as usize;
                vm.heap.release(v);
                n
            }
            Ok(None) => 0,
            Err(e) => {
                vm.heap.release(tie_obj);
                return Err(e);
            }
        };
        let mut out = Vec::with_capacity(sz);
        for i in 0..sz {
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn base_or_parent_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let caller_pkg = vm.caller_package();
    let isa_id = vm.get_global_array(caller_pkg, SymId::ISA);
    for a in args.into_iter().skip(1) {
        let s = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if s == "-norequire" || s.is_empty() {
            continue;
        }
        let _ = load_module(vm, &s, false, None, caller_pkg);
        let sv = vm.heap.alloc_str(s);
        if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(isa_id) {
            arr.push(sv);
        }
    }
    vm.bump_isa_epoch();
    Ok(Value::ONE)
}

// =========================================================================
// UNIVERSAL (import + VERSION)
// =========================================================================

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn universal_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.len() > 1 {
        return Err(vm.err_at_cur("UNIVERSAL does not export anything"));
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn register_b_module(vm: &mut Vm, pkg: SymId) {
    register_native(vm, pkg, "svref_2object", b_svref_2object, false);
    register_native(vm, pkg, "class", b_class, false);
    register_native(vm, pkg, "sv_undef", b_sv_undef, false);
    register_native(vm, pkg, "sv_yes", b_sv_undef, false);
    register_native(vm, pkg, "sv_no", b_sv_undef, false);
    register_native(vm, pkg, "walkoptree", b_walkoptree, false);
    register_native(vm, pkg, "import", exporter_import, false);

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

    let _ = vm.run_source_in_file(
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn b_make_blessed_hash(vm: &mut Vm, class_name: &str, fields: &[(&str, Value)]) -> Value {
    let mut h = PerlHash::new();
    for &(k, v) in fields {
        h.insert(k.to_owned(), v);
    }
    let hid = vm.heap.alloc(HeapObj::Hash(h));
    let cls = vm.interner.intern(class_name);
    vm.heap.set_blessed(hid, Some(cls));
    let rv = vm.heap.alloc_ref(hid);
    vm.heap.release_id(hid);
    rv
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn b_self_field(vm: &Vm, self_val: Value, key: &str) -> Option<Value> {
    let hid = self_val.as_ref_target(&vm.heap)?;
    match vm.heap.get(hid) {
        Some(HeapObj::Hash(m)) => m.get(key).copied(),
        _ => None,
    }
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn b_make_special(vm: &mut Vm) -> Value {
    b_make_blessed_hash(vm, "B::SPECIAL", &[])
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn b_make_hv(vm: &mut Vm, stash_name: &str) -> Value {
    let nv = vm.heap.alloc_str(stash_name.to_owned());
    b_make_blessed_hash(vm, "B::HV", &[("_name", nv)])
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn b_make_gv(vm: &mut Vm, pkg_name: &str, glob_name: &str, gid_opt: Option<GcId>) -> Value {
    let pv = vm.heap.alloc_str(pkg_name.to_owned());
    let nv = vm.heap.alloc_str(glob_name.to_owned());
    let gv = Value::from_i48_unchecked(gid_opt.map(|g| g.0 as i64).unwrap_or(-1));
    b_make_blessed_hash(vm, "B::GV", &[("_pkg", pv), ("_name", nv), ("_gid", gv)])
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn b_gv_egv(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    vm.heap.retain(v);
    Ok(v)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn b_gv_is_gp(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn b_cv_root(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(b_make_blessed_hash(vm, "B::OP", &[]))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn b_sv_flags(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ZERO)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn b_sv_undef(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(b_make_special(vm))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn b_walkoptree(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::UNDEF)
}

// =========================================================================
// Filter::Util::Call (source filter interface)
// =========================================================================

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn filter_util_add(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn filter_util_del(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn filter_util_read(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ZERO)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn filter_util_read_exact(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ZERO)
}

// =========================================================================
// charnames (viacode / vianame / string_vianame — lazy Unicode table loader)
// =========================================================================

struct CharnamesTable {
    by_code: FxHashMap<u32, String>,
    by_name: FxHashMap<String, Vec<u32>>,
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn ensure_charnames_table(vm: &Vm) {
    let already = CHARNAMES_CACHE.with(|c| c.borrow().is_some());
    if already {
        return;
    }
    let mut tbl = CharnamesTable {
        by_code: FxHashMap::default(),
        by_name: FxHashMap::default(),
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
        if let Ok(content) = fs::read_to_string(&ud_path) {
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
            if let Ok(na) = fs::read_to_string(&na_path) {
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
            if let Ok(ns) = fs::read_to_string(&ns_path) {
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
    CHARNAMES_CACHE.with(|c| {
        *c.borrow_mut() = Some(tbl);
    });
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn charnames_viacode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(cp) = parse_charnames_cp(vm, v) else {
        return Ok(Value::UNDEF);
    };
    ensure_charnames_table(vm);
    let found = CHARNAMES_CACHE.with(|c| {
        c.borrow()
            .as_ref()
            .and_then(|t| t.by_code.get(&cp).cloned())
    });
    if let Some(name) = found.or_else(|| algorithmic_unicode_name(cp)) {
        return Ok(vm.heap.alloc_str(name));
    }
    Ok(vm.heap.alloc_str(format!("U+{:04X}", cp)))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn lookup_charnames_cps(vm: &Vm, raw_name: &str) -> Option<Vec<u32>> {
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
    CHARNAMES_CACHE.with(|c| {
        c.borrow()
            .as_ref()
            .and_then(|t| t.by_name.get(name).cloned())
    })
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
// =========================================================================
// threads & threads::shared native helpers (isolation, dirh, shared registry)
// =========================================================================

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn mark_shared_id(vm: &Vm, id: GcId) {
    let vm_addr = vm as *const Vm as usize;
    let gen = vm.heap.slot_gen(id);
    SHARED_IDS.with(|set| {
        let mut s = set.borrow_mut();
        if s.len() > 512 {
            s.retain(|&(va, gid, g)| va != vm_addr || vm.heap.is_alive_gen(GcId(gid), g));
        }
        s.insert((vm_addr, id.0, gen));
    });
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn is_shared_id(vm: &Vm, id: GcId) -> bool {
    let vm_addr = vm as *const Vm as usize;
    let gen = vm.heap.slot_gen(id);
    SHARED_IDS.with(|set| {
        let s = set.borrow();
        !s.is_empty() && s.contains(&(vm_addr, id.0, gen))
    })
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn ts_share(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    if let Some(tid) = resolve_share_target(vm, v) {
        mark_shared_id(vm, tid);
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn ts_is_shared(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    if let Some(tid) = resolve_share_target(vm, v) {
        if is_shared_id(vm, tid) {
            return Ok(Value::from_i48_unchecked(tid.0 as i64 + 0x1000_0000));
        }
    }
    Ok(Value::UNDEF)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn sync_ts_locked_global(vm: &mut Vm) {
    let vm_addr = vm as *const Vm as usize;
    let total: i64 = ACTIVE_LOCKS.with(|map| {
        map.borrow()
            .iter()
            .filter(|(&(va, _, _), _)| va == vm_addr)
            .map(|(_, e)| e.count as i64)
            .sum()
    });
    let pkg = vm.interner.intern("threads::shared");
    let sym = vm.interner.intern("LOCKED");
    vm.set_global_scalar(pkg, sym, Value::from_i48_unchecked(total));
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn current_frame_depth(vm: &Vm) -> usize {
    let mut depth = 0usize;
    while depth < 256 && vm.caller_info(depth).is_some() {
        depth += 1;
    }
    depth + 1
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn find_enclosing_block_end_pc(vm: &Vm, fid: u32, lock_ip: usize) -> usize {
    let Some(sub) = vm.subs.get(fid as usize) else {
        return usize::MAX;
    };
    let ops = &sub.ops;
    let mut prev_slot: Option<u32> = None;
    for &(pc_u32, slot) in &sub.hint_ranges {
        let pc = pc_u32 as usize;
        let is_begin_snapshot = prev_slot.is_some_and(|ps| slot > ps);
        prev_slot = Some(slot);
        if pc < lock_ip || is_begin_snapshot {
            continue;
        }
        let is_inner_cond_end = (lock_ip..pc.min(ops.len())).any(|i| {
            matches!(
                ops[i],
                Op::JumpIfFalse { target, .. } | Op::JumpIfTrue { target, .. }
                    if target as usize == pc
            )
        });
        if !is_inner_cond_end {
            return pc;
        }
    }
    ops.len()
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn prune_expired_unguarded_locks(vm: &mut Vm) {
    let vm_addr = vm as *const Vm as usize;
    let has_any = ACTIVE_LOCKS.with(|map| !map.borrow().is_empty());
    if !has_any {
        return;
    }
    let cur_tid = THREAD_TID_STACK.with(|st| st.borrow().last().copied().unwrap_or(0));
    let (cur_fid, cur_ip) = vm.current_callsite_key();
    let cur_depth = current_frame_depth(vm);
    let mut removed_keys: Vec<(usize, u32, u32)> = Vec::new();
    let mut changed = false;

    ACTIVE_LOCKS.with(|map| {
        let mut m = map.borrow_mut();
        m.retain(|&key, entry| {
            if key.0 != vm_addr {
                return true;
            }
            if !vm.heap.is_alive_gen(GcId(key.1), key.2) {
                changed = true;
                return false;
            }
            if entry.owner_tid != cur_tid || entry.unguarded_scopes.is_empty() {
                return true;
            }
            let before = entry.unguarded_scopes.len();
            entry.unguarded_scopes.retain(|&(lfid, lip, end_pc, ldepth)| {
                let expired = if cur_depth < ldepth {
                    true
                } else if cur_depth == ldepth {
                    cur_fid != lfid || cur_ip >= end_pc || cur_ip < lip
                } else {
                    false
                };
                !expired
            });
            let dropped = (before - entry.unguarded_scopes.len()) as u32;
            if dropped > 0 {
                changed = true;
                entry.count = entry.count.saturating_sub(dropped);
                for _ in 0..dropped {
                    removed_keys.push(key);
                }
            }
            entry.count > 0
        });
    });

    if !removed_keys.is_empty() {
        THREAD_LOCK_STACK.with(|st| {
            let mut stack = st.borrow_mut();
            if let Some(top) = stack.last_mut() {
                for key in removed_keys {
                    if let Some(pos) = top.iter().rposition(|k| *k == key) {
                        top.remove(pos);
                    }
                }
            }
        });
    }
    if changed {
        sync_ts_locked_global(vm);
    }
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn drain_pending_threads_if_needed(vm: &mut Vm) -> VmResult<()> {
    let cur_tid = THREAD_TID_STACK.with(|st| st.borrow().last().copied().unwrap_or(0));
    if cur_tid != 0 {
        return Ok(());
    }
    let thr_pkg = vm.interner.intern("threads");
    let pend_sym = vm.interner.intern("PENDING");
    let has_pending = vm
        .get_global_array_opt(thr_pkg, pend_sym)
        .and_then(|aid| match vm.heap.get(aid) {
            Some(HeapObj::Array(arr)) => Some(!arr.is_empty()),
            _ => None,
        })
        .unwrap_or(false);
    if !has_pending {
        return Ok(());
    }
    let drain_sym = vm.interner.intern("_drain_pending");
    if let Some(callee) = vm.find_sub_in_pkg(thr_pkg, drain_sym) {
        vm.heap.retain(callee);
        let res = vm.call_value(callee, Vec::new(), Context::Void);
        vm.heap.release(callee);
        let rv = res?;
        vm.heap.release(rv);
    }
    Ok(())
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn threads_call_impl_with_prune(
    vm: &mut Vm,
    impl_name: &str,
    args: Vec<Value>,
    ctx: Context,
    set_caller_pkg: bool,
) -> VmResult<Value> {
    prune_expired_unguarded_locks(vm);
    let thr_pkg = vm.interner.intern("threads");
    if set_caller_pkg {
        let caller_str = vm.interner.resolve(vm.current_package()).to_owned();
        let sym = vm.interner.intern("_CREATE_CALLER");
        let val = vm.heap.alloc_str(caller_str);
        vm.set_global_scalar(thr_pkg, sym, val);
        vm.heap.release(val);
    }
    let impl_sym = vm.interner.intern(impl_name);
    let Some(callee) = vm.find_sub_in_pkg(thr_pkg, impl_sym) else {
        return Ok(Value::UNDEF);
    };
    for &a in &args {
        vm.heap.retain(a);
    }
    vm.heap.retain(callee);
    let res = vm.call_value(callee, args, ctx);
    vm.heap.release(callee);
    if res.is_ok() && ctx == Context::List && impl_name == "_join_impl" {
        vm.list_written = true;
    }
    res
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn threads_create_native(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    threads_call_impl_with_prune(vm, "_create_impl", args, ctx, true)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn threads_join_native(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    threads_call_impl_with_prune(vm, "_join_impl", args, ctx, false)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn threads_detach_native(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    threads_call_impl_with_prune(vm, "_detach_impl", args, ctx, false)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn release_lock_key(vm: &mut Vm, key: (usize, u32, u32), owner_filter: Option<i64>) -> u32 {
    let rem = ACTIVE_LOCKS.with(|map| {
        let mut m = map.borrow_mut();
        if let Some(entry) = m.get_mut(&key) {
            if let Some(want_owner) = owner_filter {
                if entry.owner_tid != want_owner {
                    return entry.count;
                }
            }
            if entry.count > 1 {
                entry.count -= 1;
                if entry.unguarded_scopes.len() as u32 > entry.count {
                    entry.unguarded_scopes.pop();
                }
                entry.count
            } else {
                m.remove(&key);
                0
            }
        } else {
            0
        }
    });
    sync_ts_locked_global(vm);
    rem
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn ts_lock_impl(vm: &mut Vm, args: Vec<Value>, guarded: bool) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Err(vm.err_at_cur("lock can only be used on shared values"));
    };
    let Some(tid) = resolve_share_target(vm, v) else {
        return Err(vm.err_at_cur("lock can only be used on shared values"));
    };
    let threads_pkg = vm.interner.intern("threads");
    let create_sym = vm.interner.intern("create");
    let threads_loaded = vm.find_sub_in_pkg(threads_pkg, create_sym).is_some();
    if threads_loaded && !is_shared_id(vm, tid) {
        return Err(vm.err_at_cur("lock can only be used on shared values"));
    }
    prune_expired_unguarded_locks(vm);

    let vm_addr = vm as *const Vm as usize;
    let gen = vm.heap.slot_gen(tid);
    let key = (vm_addr, tid.0, gen);
    let cur_tid = THREAD_TID_STACK.with(|st| st.borrow().last().copied().unwrap_or(0));
    let scope_info = if !guarded {
        let (fid, ip) = vm.current_callsite_key();
        let depth = current_frame_depth(vm);
        let end_pc = find_enclosing_block_end_pc(vm, fid, ip);
        Some((fid, ip, end_pc, depth))
    } else {
        None
    };

    let mut pushed_new = true;
    let conflict = ACTIVE_LOCKS.with(|map| {
        let mut m = map.borrow_mut();
        if m.len() > 256 {
            m.retain(|&(va, gid, g), _| va != vm_addr || vm.heap.is_alive_gen(GcId(gid), g));
        }
        if let Some(entry) = m.get_mut(&key) {
            if entry.count > 0 && entry.owner_tid != cur_tid {
                return true;
            }
            entry.owner_tid = cur_tid;
            if let Some(sc) = scope_info {
                if entry
                    .unguarded_scopes
                    .iter()
                    .any(|&(lfid, lip, _, ldepth)| lfid == sc.0 && lip == sc.1 && ldepth == sc.3)
                {
                    pushed_new = false;
                } else {
                    entry.count = entry.count.saturating_add(1);
                    entry.unguarded_scopes.push(sc);
                }
            } else {
                entry.count = entry.count.saturating_add(1);
            }
        } else {
            let mut scopes = Vec::new();
            if let Some(sc) = scope_info {
                scopes.push(sc);
            }
            m.insert(
                key,
                LockEntry {
                    owner_tid: cur_tid,
                    count: 1,
                    unguarded_scopes: scopes,
                },
            );
        }
        false
    });
    if conflict && cur_tid != 0 {
        return Err("__THREADS_DEFER__\n".to_owned());
    }
    if pushed_new {
        THREAD_LOCK_STACK.with(|st| {
            let mut stack = st.borrow_mut();
            if let Some(top) = stack.last_mut() {
                top.push(key);
            }
        });
    }
    sync_ts_locked_global(vm);

    if v.as_ref_target(&vm.heap).is_some() {
        vm.heap.retain(v);
        return Ok(v);
    }
    Ok(vm.heap.alloc_ref(tid))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn ts_lock(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    ts_lock_impl(vm, args, false)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn ts_lock_acquire(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    ts_lock_impl(vm, args, true)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn ts_lock_release(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut rem = 0u32;
    if let Some(&v) = args.first() {
        if let Some(tid) = resolve_share_target(vm, v) {
            let vm_addr = vm as *const Vm as usize;
            let gen = vm.heap.slot_gen(tid);
            let key = (vm_addr, tid.0, gen);
            let cur_tid = THREAD_TID_STACK.with(|st| st.borrow().last().copied().unwrap_or(0));
            rem = release_lock_key(vm, key, Some(cur_tid));
            THREAD_LOCK_STACK.with(|st| {
                let mut stack = st.borrow_mut();
                if let Some(top) = stack.last_mut() {
                    if let Some(pos) = top.iter().rposition(|k| *k == key) {
                        top.remove(pos);
                    }
                }
            });
            if rem == 0 {
                drain_pending_threads_if_needed(vm)?;
            }
        }
    }
    Ok(Value::from_i48_unchecked(rem as i64))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn ts_lock_count(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    prune_expired_unguarded_locks(vm);
    if let Some(&v) = args.first() {
        if let Some(tid) = resolve_share_target(vm, v) {
            let vm_addr = vm as *const Vm as usize;
            let gen = vm.heap.slot_gen(tid);
            let cnt = ACTIVE_LOCKS.with(|map| {
                map.borrow()
                    .get(&(vm_addr, tid.0, gen))
                    .map(|e| e.count as i64)
                    .unwrap_or(0)
            });
            return Ok(Value::from_i48_unchecked(cnt));
        }
    }
    Ok(Value::ZERO)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn ts_cond_unlock(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::ZERO);
    };
    let Some(tid) = resolve_share_target(vm, v) else {
        return Ok(Value::ZERO);
    };
    let vm_addr = vm as *const Vm as usize;
    let gen = vm.heap.slot_gen(tid);
    let key = (vm_addr, tid.0, gen);
    let cur_tid = THREAD_TID_STACK.with(|st| st.borrow().last().copied().unwrap_or(0));
    let mut saved_scopes: Option<Vec<(u32, usize, usize, usize)>> = None;
    let prev = ACTIVE_LOCKS.with(|map| {
        let mut m = map.borrow_mut();
        if let Some(entry) = m.get(&key) {
            if entry.owner_tid == cur_tid {
                let c = entry.count;
                if let Some(removed) = m.remove(&key) {
                    if !removed.unguarded_scopes.is_empty() {
                        saved_scopes = Some(removed.unguarded_scopes);
                    }
                }
                return c;
            }
        }
        0
    });
    if let Some(scopes) = saved_scopes {
        COND_SAVED_SCOPES.with(|s| {
            s.borrow_mut().insert(key, scopes);
        });
    }
    if prev > 0 {
        sync_ts_locked_global(vm);
    }
    Ok(Value::from_i48_unchecked(prev as i64))
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn ts_cond_relock(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::ONE);
    };
    let count = args.get(1).copied().map(|x| x.to_i64(&vm.heap)).unwrap_or(1).max(1) as u32;
    if let Some(tid) = resolve_share_target(vm, v) {
        let vm_addr = vm as *const Vm as usize;
        let gen = vm.heap.slot_gen(tid);
        let key = (vm_addr, tid.0, gen);
        let cur_tid = THREAD_TID_STACK.with(|st| st.borrow().last().copied().unwrap_or(0));
        let restored_scopes = COND_SAVED_SCOPES
            .with(|s| s.borrow_mut().remove(&key))
            .unwrap_or_default();
        ACTIVE_LOCKS.with(|map| {
            let mut m = map.borrow_mut();
            let entry = m.entry(key).or_insert(LockEntry {
                owner_tid: cur_tid,
                count: 0,
                unguarded_scopes: Vec::new(),
            });
            entry.owner_tid = cur_tid;
            entry.count = entry.count.saturating_add(count);
            if !restored_scopes.is_empty() {
                entry.unguarded_scopes.extend(restored_scopes);
            }
        });
        sync_ts_locked_global(vm);
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn ts_mark_shared(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if let Some(&v) = args.first() {
        if let Some(tid) = resolve_share_target(vm, v) {
            mark_shared_id(vm, tid);
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn snapshot_internal_plex_globs(vm: &Vm) -> FxHashSet<GcId> {
    let mut set = FxHashSet::default();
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn record_new_threads_internal_globs(vm: &Vm, before: &FxHashSet<GcId>) {
    let vm_addr = vm as *const Vm as usize;
    let limit = (vm.heap.stats.peak_live_objects as u32).saturating_add(16);
    THREADS_INTERNAL_GLOBS.with(|set| {
        let mut s = set.borrow_mut();
        if s.len() > 512 {
            s.retain(|&(va, gid, g)| va != vm_addr || vm.heap.is_alive_gen(GcId(gid), g));
        }
        for idx in 0..limit {
            let id = GcId(idx);
            if before.contains(&id) {
                continue;
            }
            if let Some(slot) = vm.heap.slot(id) {
                if let HeapObj::Glob(g) = &slot.obj {
                    if vm.interner.resolve(g.name).starts_with("__perlrs_") {
                        s.insert((vm_addr, id.0, slot.header.gen));
                    }
                }
            }
        }
    });
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn is_threads_internal_glob(vm: &Vm, id: GcId) -> bool {
    let vm_addr = vm as *const Vm as usize;
    let gen = vm.heap.slot_gen(id);
    THREADS_INTERNAL_GLOBS.with(|set| {
        let s = set.borrow();
        !s.is_empty() && s.contains(&(vm_addr, id.0, gen))
    })
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn collect_threads_internal_excludes(vm: &Vm, self_val: Option<Value>, args_ref: Option<Value>, limit: u32) -> FxHashSet<GcId> {
    let mut exclude = FxHashSet::default();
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn threads_snapshot_state(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let code_val = args.first().copied();
    let self_val = args.get(1).copied();
    let args_ref = args.get(2).copied();
    let cur_tid = args.get(3).copied().map(|v| v.to_i64(&vm.heap)).unwrap_or(1);

    THREAD_TID_STACK.with(|st| st.borrow_mut().push(cur_tid));
    THREAD_LOCK_STACK.with(|st| st.borrow_mut().push(Vec::new()));

    let limit = (vm.heap.stats.peak_live_objects as u32).saturating_add(16);
    let threads_pkg = vm.interner.intern("threads");
    let lock_guard_pkg = vm.interner.intern("threads::shared::_LockGuard");
    let exclude = collect_threads_internal_excludes(vm, self_val, args_ref, limit);

    let mut dir_positions = Vec::new();
    let mut scalar_ids: Vec<(GcId, u32)> = Vec::new();
    let mut empty_glob_scalars: Vec<(GcId, u32)> = Vec::new();
    let mut array_ids: Vec<(GcId, u32)> = Vec::new();
    let mut hash_ids: Vec<(GcId, u32)> = Vec::new();

    let mut visited = FxHashSet::default();
    let mut worklist: Vec<GcId> = Vec::new();

    let enqueue = |id: GcId, exclude: &FxHashSet<GcId>, visited: &mut FxHashSet<GcId>, worklist: &mut Vec<GcId>| {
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

    THREAD_SNAPS.with(|st| {
        st.borrow_mut().push(ThreadSnapshot {
            dir_positions,
            scalars,
            empty_glob_scalars,
            arrays,
            hashes,
        });
    });
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn threads_restore_state(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let exiting_tid = THREAD_TID_STACK.with(|st| st.borrow_mut().pop()).unwrap_or(0);
    let held_locks = THREAD_LOCK_STACK.with(|st| st.borrow_mut().pop()).unwrap_or_default();
    if !held_locks.is_empty() {
        for key in held_locks.into_iter().rev() {
            release_lock_key(vm, key, Some(exiting_tid));
        }
    }

    let snap = THREAD_SNAPS.with(|st| st.borrow_mut().pop());
    let Some(snap) = snap else {
        return Ok(Value::ONE);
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
            && !vm.readonly_ids.contains_key(&cid)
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
                    && !vm.readonly_ids.contains_key(&cid)
                {
                    vm.heap.cell_set(cid, Value::UNDEF);
                }
            }
        }
    }

    for (aid, gen, elems) in snap.arrays {
        if vm.heap.is_alive_gen(aid, gen)
            && !is_shared_id(vm, aid)
            && !vm.tied_arrays.contains_live(aid, &vm.heap)
        {
            let old = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(aid) {
                Some(std::mem::replace(arr, elems))
            } else {
                None
            };
            if let Some(old_elems) = old {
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
        if vm.heap.is_alive_gen(hid, gen)
            && !is_shared_id(vm, hid)
            && !vm.tied_hashes.contains_live(hid, &vm.heap)
        {
            let mut restored = PerlHash::with_capacity(entries.len());
            for (k, v) in entries {
                restored.insert(k, v);
            }
            let old = if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                Some(std::mem::replace(m, restored))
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

    Ok(Value::ONE)
}

// =========================================================================
// overload (import / unimport / constant / remove_constant / StrVal / etc.)
// =========================================================================

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn overload_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let ol_pkg = vm.interner.intern("overload");
    let cur_pkg = vm.current_package();
    let caller_pkg = if cur_pkg == ol_pkg { vm.caller_package() } else { cur_pkg };
    let mut i = 1;
    while i + 1 < args.len() {
        let op = args[i].to_perl_string(&vm.heap, &vm.interner).into_owned();
        let handler = args[i + 1];
        vm.set_overload(caller_pkg, op, handler);
        i += 2;
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn overload_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let ol_pkg = vm.interner.intern("overload");
    let cur_pkg = vm.current_package();
    let caller_pkg = if cur_pkg == ol_pkg { vm.caller_package() } else { cur_pkg };
    if args.len() <= 1 {
        let to_remove: Vec<String> = vm
            .overloads
            .keys()
            .filter(|(p, _)| *p == caller_pkg)
            .map(|(_, k)| k.clone())
            .collect();
        for k in to_remove {
            if let Some(old) = vm.overloads.remove(&(caller_pkg, k)) {
                vm.heap.release(old);
            }
        }
    } else {
        for &a in &args[1..] {
            let op = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
            if let Some(old) = vm.overloads.remove(&(caller_pkg, op)) {
                vm.heap.release(old);
            }
        }
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
    let mut h_bits = vm.get_global_scalar(SymId::MAIN, h_sym).to_i64(&vm.heap);
    let hid = vm.get_global_hash(SymId::MAIN, h_sym);
    while i + 1 < args.len() {
        let cat = args[i].to_perl_string(&vm.heap, &vm.interner).into_owned();
        let handler = args[i + 1];
        if let Some(bit) = overload_const_bit(&cat) {
            if handler.is_defined(&vm.heap) {
                h_bits |= bit | 0x0002_0000;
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
        i += 2;
    }
    let nv = Value::from_i64(h_bits, &mut vm.heap);
    vm.set_global_scalar(SymId::MAIN, h_sym, nv);
    vm.heap.release(nv);
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
    let mut h_bits = vm.get_global_scalar(SymId::MAIN, h_sym).to_i64(&vm.heap);
    let hid = vm.get_global_hash(SymId::MAIN, h_sym);
    for cat in cats {
        if let Some(bit) = overload_const_bit(&cat) {
            h_bits &= !bit;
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
    let nv = Value::from_i64(h_bits, &mut vm.heap);
    vm.set_global_scalar(SymId::MAIN, h_sym, nv);
    vm.heap.release(nv);
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn overload_overloaded(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::FALSE);
    };
    Ok(if vm.is_overloaded(v) { Value::ONE } else { Value::FALSE })
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn overload_strval(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    overload_addrref(vm, args, ctx)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

// =========================================================================
// re::import / re::unimport / re::regmust
// =========================================================================

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn re_import(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let re_pkg = vm.interner.intern("re");
    let cur_pkg = vm.current_package();
    let to_pkg = if cur_pkg == re_pkg { vm.caller_package() } else { cur_pkg };
    let h_sym = vm.interner.intern("^H");
    let debug_sym = vm.interner.intern("_DEBUG");
    let mut h_bits = vm.get_global_scalar(SymId::MAIN, h_sym).to_i64(&vm.heap);
    let mut h_changed = false;
    let mut exports: Vec<Value> = Vec::new();

    for &arg in args.iter().skip(1) {
        let s = arg.to_perl_string(&vm.heap, &vm.interner).into_owned();
        match s.as_str() {
            "debug" | "debugcolor" | "DEBUG" | "DEBUGCOLOR" => {
                vm.set_global_scalar(re_pkg, debug_sym, Value::ONE);
                vm.set_live_hint_str("re/debug", Some("1"));
                h_bits |= 0x0002_0000;
                h_changed = true;
            }
            "Debug" | "Debugcolor" => {
                vm.set_global_scalar(re_pkg, debug_sym, Value::ONE);
                vm.set_live_hint_str("re/debug", Some("1"));
                h_bits |= 0x0002_0000;
                h_changed = true;
                break;
            }
            "eval" => {
                h_bits |= 0x0020_0000;
                h_changed = true;
            }
            "taint" => {
                h_bits |= 0x0010_0000;
                h_changed = true;
            }
            "strict" => {
                vm.set_live_hint_str("re/strict", Some("1"));
                h_bits |= 0x0002_0000;
                h_changed = true;
            }
            f if f.starts_with('/') => {
                let cur = vm.get_live_hint_str("re/flags").unwrap_or_default();
                let merged = re_merge_flags(&cur, &f[1..], false);
                if merged.is_empty() {
                    vm.set_live_hint_str("re/flags", None);
                    vm.set_live_hint_str("reflags", None);
                    h_bits &= !0x0200_0000;
                } else {
                    vm.set_live_hint_str("re/flags", Some(&merged));
                    vm.set_live_hint_str("reflags", Some(&merged));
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

    if h_changed {
        let nv = Value::from_i64(h_bits, &mut vm.heap);
        vm.set_global_scalar(SymId::MAIN, h_sym, nv);
        vm.heap.release(nv);
    }
    if !exports.is_empty() {
        export_symbols(vm, re_pkg, to_pkg, &exports);
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn re_unimport(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let re_pkg = vm.interner.intern("re");
    let h_sym = vm.interner.intern("^H");
    let debug_sym = vm.interner.intern("_DEBUG");
    let mut h_bits = vm.get_global_scalar(SymId::MAIN, h_sym).to_i64(&vm.heap);
    let mut h_changed = false;

    if args.len() <= 1 {
        vm.set_global_scalar(re_pkg, debug_sym, Value::ZERO);
        vm.set_live_hint_str("re/debug", None);
        vm.set_live_hint_str("re/strict", None);
        vm.set_live_hint_str("re/flags", None);
        vm.set_live_hint_str("reflags", None);
        h_bits &= !(0x0020_0000 | 0x0010_0000 | 0x0200_0000);
        h_changed = true;
    } else {
        for &arg in args.iter().skip(1) {
            let s = arg.to_perl_string(&vm.heap, &vm.interner).into_owned();
            match s.as_str() {
                "debug" | "Debug" | "debugcolor" | "Debugcolor" | "DEBUG" | "DEBUGCOLOR" => {
                    vm.set_global_scalar(re_pkg, debug_sym, Value::ZERO);
                    vm.set_live_hint_str("re/debug", None);
                }
                "eval" => {
                    h_bits &= !0x0020_0000;
                    h_changed = true;
                }
                "taint" => {
                    h_bits &= !0x0010_0000;
                    h_changed = true;
                }
                "strict" => {
                    vm.set_live_hint_str("re/strict", None);
                }
                f if f.starts_with('/') => {
                    let cur = vm.get_live_hint_str("re/flags").unwrap_or_default();
                    let merged = if f.len() == 1 {
                        String::new()
                    } else {
                        re_merge_flags(&cur, &f[1..], true)
                    };
                    if merged.is_empty() {
                        vm.set_live_hint_str("re/flags", None);
                        vm.set_live_hint_str("reflags", None);
                        h_bits &= !0x0200_0000;
                    } else {
                        vm.set_live_hint_str("re/flags", Some(&merged));
                        vm.set_live_hint_str("reflags", Some(&merged));
                    }
                    h_changed = true;
                }
                _ => {}
            }
        }
    }

    if h_changed {
        let nv = Value::from_i64(h_bits, &mut vm.heap);
        vm.set_global_scalar(SymId::MAIN, h_sym, nv);
        vm.heap.release(nv);
    }
    Ok(Value::ONE)
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn attributes_get(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Err("Usage: attributes::get $ref\n".to_owned());
    };
    let Some(tid) = attributes_resolve_target(vm, v) else {
        return Err("Usage: attributes::get $ref\n".to_owned());
    };
    let vm_addr = vm as *const Vm as usize;
    let gen = vm.heap.slot_gen(tid);
    let reg_attrs: Vec<String> = ATTR_REGISTRY.with(|reg| {
        reg.borrow()
            .get(&(vm_addr, tid.0, gen))
            .cloned()
            .unwrap_or_default()
    });
    let mut attrs: Vec<String> = reg_attrs
        .iter()
        .filter(|a| a.as_str() != "!lvalue")
        .cloned()
        .collect();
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn attributes_import(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    if args.len() <= 1 {
        return Ok(Value::ONE);
    }
    if args.len() >= 3 {
        if let Some(tid) = attributes_resolve_target(vm, args[2]) {
            let vm_addr = vm as *const Vm as usize;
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
                            let cur_reg: Vec<String> = ATTR_REGISTRY.with(|reg| {
                                reg.borrow()
                                    .get(&(vm_addr, tid.0, gen))
                                    .cloned()
                                    .unwrap_or_default()
                            });
                            let was_lv = attributes_sub_has_lvalue(vm, tid, &cur_reg);
                            let is_defined = match vm.heap.get(tid) {
                                Some(HeapObj::Closure { func_id, .. }) => {
                                    (*func_id & 0x8000_0000) != 0
                                        || vm
                                            .subs
                                            .get(*func_id as usize)
                                            .is_some_and(|s| !s.ops.is_empty())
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
                                ATTR_REGISTRY.with(|reg| {
                                    let mut map = reg.borrow_mut();
                                    let entry = map.entry((vm_addr, tid.0, gen)).or_default();
                                    entry.retain(|x| x != "!lvalue");
                                    if !entry.iter().any(|x| x == "lvalue") {
                                        entry.push("lvalue".to_owned());
                                    }
                                });
                            } else {
                                if was_lv && is_defined && misc_warn_on {
                                    vm.emit_runtime_warning(format!(
                                        "lvalue attribute removed from already-defined subroutine at {} line {}.\n",
                                        file, line
                                    ))?;
                                }
                                ATTR_REGISTRY.with(|reg| {
                                    let mut map = reg.borrow_mut();
                                    let entry = map.entry((vm_addr, tid.0, gen)).or_default();
                                    entry.retain(|x| x != "lvalue");
                                    if !entry.iter().any(|x| x == "!lvalue") {
                                        entry.push("!lvalue".to_owned());
                                    }
                                });
                            }
                            continue;
                        }
                        ("method", None) => {
                            ATTR_REGISTRY.with(|reg| {
                                let mut map = reg.borrow_mut();
                                let entry = map.entry((vm_addr, tid.0, gen)).or_default();
                                if !negated {
                                    if !entry.iter().any(|x| x == "method") {
                                        entry.push("method".to_owned());
                                    }
                                } else {
                                    entry.retain(|x| x != "method");
                                }
                            });
                            continue;
                        }
                        ("const", None) => {
                            let was_const = ATTR_REGISTRY.with(|reg| {
                                reg.borrow()
                                    .get(&(vm_addr, tid.0, gen))
                                    .is_some_and(|v| v.iter().any(|x| x == "const"))
                            });
                            if !negated {
                                if !was_const {
                                    let is_anon = match vm.heap.get(tid) {
                                        Some(HeapObj::Closure { func_id, .. })
                                            if (*func_id & 0x8000_0000) == 0 =>
                                        {
                                            vm.subs
                                                .get(*func_id as usize)
                                                .is_some_and(|s| s.name == SymId::EMPTY)
                                        }
                                        _ => false,
                                    };
                                    if is_anon {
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
                                        let entry = if items.len() == 1 {
                                            SubEntry::Constant(items.into_iter().next().unwrap())
                                        } else {
                                            SubEntry::ConstantList(items)
                                        };
                                        let new_idx = vm.native_entries.len();
                                        vm.native_entries.push(entry);
                                        let new_fid = 0x8000_0000 | (new_idx as u32);
                                        let mut old_upvals = Vec::new();
                                        if let Some(HeapObj::Closure { func_id, upvalues, .. }) =
                                            vm.heap.get_mut(tid)
                                        {
                                            *func_id = new_fid;
                                            old_upvals = std::mem::take(upvalues);
                                        }
                                        for uid in old_upvals {
                                            vm.heap.release_id(uid);
                                        }
                                    } else if misc_warn_on {
                                        vm.emit_runtime_warning(format!(
                                            "Useless use of attribute \"const\" at {} line {}.\n",
                                            file, line
                                        ))?;
                                    }
                                    ATTR_REGISTRY.with(|reg| {
                                        let mut map = reg.borrow_mut();
                                        let entry = map.entry((vm_addr, tid.0, gen)).or_default();
                                        if !entry.iter().any(|x| x == "const") {
                                            entry.push("const".to_owned());
                                        }
                                    });
                                }
                            } else {
                                ATTR_REGISTRY.with(|reg| {
                                    if let Some(entry) = reg.borrow_mut().get_mut(&(vm_addr, tid.0, gen)) {
                                        entry.retain(|x| x != "const");
                                    }
                                });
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
                                    if let Some(sub) = vm.subs.get_mut(fid as usize) {
                                        sub.proto = Some(new_proto.to_owned());
                                    }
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
                            mark_shared_id(vm, tid);
                            ATTR_REGISTRY.with(|reg| {
                                let mut map = reg.borrow_mut();
                                let entry = map.entry((vm_addr, tid.0, gen)).or_default();
                                if !entry.iter().any(|x| x == "shared") {
                                    entry.push("shared".to_owned());
                                }
                            });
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
                    let reserved_warn_on = (wmask & warn_flags::SYNTAX) != 0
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.push(vm.heap.alloc_str(rx.pattern.clone()));
        vm.list_buf.push(vm.heap.alloc_str(mods));
        vm.list_written = true;
        return Ok(Value::from_i48_unchecked(2));
    }
    Ok(vm.heap.alloc_str(format!("(?^{}:{})", mods, rx.pattern)))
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
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn common_prefix(a: &str, b: &str) -> String {
    a.chars()
        .zip(b.chars())
        .take_while(|(ca, cb)| ca == cb)
        .map(|(ca, _)| ca)
        .collect()
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn re_parse_alt(bytes: &[u8], pos: &mut usize, multiline: bool, icase: bool) -> ReOptNode {
    let mut branches = Vec::new();
    branches.push(re_parse_seq(bytes, pos, multiline, icase));
    while *pos < bytes.len() && bytes[*pos] == b'|' {
        *pos += 1;
        branches.push(re_parse_seq(bytes, pos, multiline, icase));
    }
    if branches.len() == 1 {
        return branches.pop().unwrap();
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
        let first = branches[0].exact.as_ref().unwrap();
        if branches.iter().all(|b| b.exact.as_ref().unwrap() == first) {
            exact = Some(first.clone());
            if !first.is_empty() {
                anchored = Some((0, first.clone()));
            }
        } else {
            // Common prefix -> anchored at 0
            let mut pfx = first.clone();
            for b in &branches[1..] {
                pfx = common_prefix(&pfx, b.exact.as_ref().unwrap());
            }
            if !pfx.is_empty() {
                anchored = Some((0, pfx));
            } else {
                // Check common aligned substring or common suffix
                let min_ch = branches
                    .iter()
                    .map(|b| b.exact.as_ref().unwrap().chars().count())
                    .min()
                    .unwrap_or(0);
                // First char class if all branches start with single distinct chars
                let mut first_chars: Vec<char> = Vec::new();
                for b in &branches {
                    if let Some(ch) = b.exact.as_ref().unwrap().chars().next() {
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
                            .all(|b| b.exact.as_ref().unwrap().chars().nth(off + len) == Some(ch))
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
                        sfx = common_suffix(&sfx, b.exact.as_ref().unwrap());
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn re_parse_seq(bytes: &[u8], pos: &mut usize, multiline: bool, icase: bool) -> ReOptNode {
    let mut items: Vec<ReOptNode> = Vec::new();
    while *pos < bytes.len() && bytes[*pos] != b')' && bytes[*pos] != b'|' {
        let atom = re_parse_atom(bytes, pos, multiline, icase);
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
        return items.pop().unwrap();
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn re_apply_quant(atom: ReOptNode, qmin: usize, qmax: Option<usize>) -> ReOptNode {
    if qmin == 1 && qmax == Some(1) {
        return atom;
    }
    let min_len = atom.min_len.saturating_mul(qmin);
    let min_len_ret = atom.min_len_ret.saturating_mul(qmin);
    let max_len = match (atom.max_len, qmax) {
        (Some(a), Some(b)) => Some(a.saturating_mul(b)),
        _ => None,
    };
    if let Some(ref ex) = atom.exact {
        if qmax == Some(qmin) {
            let rep = ex.repeat(qmin);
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
        if qmin >= 1 && !ex.is_empty() {
            let rep = ex.repeat(qmin);
            let flt_min = 0;
            let flt_max = qmax.map(|qm| qm.saturating_sub(qmin) * ex.chars().count());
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
    // Non-exact atom repeated `qmin` times (e.g. `(b|bb){2}`)
    let anchored = if qmin >= 1 {
        atom.anchored.as_ref().map(|(off, lit)| {
            if *off == 0 && qmin > 1 {
                (0, lit.repeat(qmin))
            } else {
                (*off, lit.clone())
            }
        })
    } else {
        None
    };
    let floating = if qmin >= 1 {
        atom.anchored.as_ref().and_then(|(off, lit)| {
            if *off == 0 && qmin >= 2 && atom.max_len != Some(atom.min_len) {
                Some((0, max_len.map(|m| m.saturating_sub(lit.len() * qmin)), lit.repeat(qmin)))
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn re_parse_atom(bytes: &[u8], pos: &mut usize, multiline: bool, icase: bool) -> ReOptNode {
    if *pos >= bytes.len() {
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
                    let n = re_parse_alt(bytes, pos, multiline, icase);
                    if *pos < bytes.len() && bytes[*pos] == b')' { *pos += 1; }
                    return n;
                }
                if *pos < bytes.len() && bytes[*pos] == b'=' {
                    // Positive lookahead `(?=...)`: minlenret = 0, minlen = 0 (Perl5 currently sets minlen=0)
                    *pos += 1;
                    let inner = re_parse_alt(bytes, pos, multiline, icase);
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
                    let _ = re_parse_alt(bytes, pos, multiline, icase);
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
                    let n = re_parse_alt(bytes, pos, sub_m, sub_i);
                    if *pos < bytes.len() && bytes[*pos] == b')' { *pos += 1; }
                    return n;
                }
                if *pos < bytes.len() && bytes[*pos] == b')' { *pos += 1; }
                return ReOptNode::empty();
            }
            let mut n = re_parse_alt(bytes, pos, multiline, icase);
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
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_cold,regular,pure_instructions")]
fn re_optimization(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(rx) = extract_compiled_regex(vm, v) else {
        return Ok(Value::UNDEF);
    };
    let mut pos = 0usize;
    let node = re_parse_alt(rx.pattern.as_bytes(), &mut pos, rx.flags.multiline, rx.flags.case_insensitive);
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

    let hid = vm.heap.alloc(HeapObj::Hash(map));
    let href = vm.heap.alloc_ref(hid);
    vm.heap.release_id(hid);
    Ok(href)
}
