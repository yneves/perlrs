use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rustc_hash::FxHashMap;

use crate::bytecode::Context;
use crate::gc::{HeapObj, PerlHash};
use crate::intern::SymId;
use crate::value::Value;
use crate::vm::{NativeFn, Vm, VmResult};

/// Load a module via `use` / `no` / `require`.
pub fn load_module(
    vm: &mut Vm,
    mod_name: &str,
    negated: bool,
    args: Option<Vec<Value>>,
    caller_pkg: SymId,
) -> VmResult<()> {
    if negated {
        return Ok(());
    }
    let inc_key = format!("{}.pm", mod_name.replace("::", "/"));
    let already_loaded = vm.has_inc(&inc_key);

    if !already_loaded {
        if register_native_module(vm, mod_name) {
            let val = vm.heap.alloc_str(format!("<native:{}>", mod_name));
            vm.set_inc(&inc_key, val);
            vm.heap.release(val);
        } else if let Some(path) = find_in_inc(vm, &inc_key) {
            let code = fs::read_to_string(&path)
                .map_err(|e| format!("Can't read {}: {}", path, e))?;
            let pv = vm.heap.alloc_str(path.clone());
            vm.set_inc(&inc_key, pv);
            vm.heap.release(pv);
            vm.run_source_in_file(&code, &path, SymId::MAIN)?;
        } else if matches!(
            mod_name,
            "strict" | "warnings" | "utf8" | "vars" | "feature" | "integer" | "bytes"
                | "overload" | "subs" | "lib" | "base" | "parent" | "constant" | "if"
                | "mro" | "Getopt::Std" | "Getopt::Long" | "PerlIO::scalar"
        ) {
            let val = vm.heap.alloc_str(format!("<pragma:{}>", mod_name));
            vm.set_inc(&inc_key, val);
            vm.heap.release(val);
        } else {
            return Err(format!("Can't locate {} in @INC", inc_key));
        }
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
            "constant" => {
                if import_args.len() >= 2 {
                    let name = import_args[0].to_perl_string(&vm.heap, &vm.interner).into_owned();
                    let val = import_args[1];
                    let sym = vm.interner.intern(&name);
                    vm.register_constant_sub(caller_pkg, sym, val);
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
            "vars" | "strict" | "warnings" | "utf8" | "feature" | "integer" | "bytes"
                | "PerlIO::scalar" => {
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
                    let _ = vm.call_named_sub(mod_sym, SymId::IMPORT, call_args, Context::Void);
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
            let _ = vm.call_named_sub(mod_sym, SymId::IMPORT, vec![mod_val], Context::Void);
        } else {
            export_symbols(vm, mod_sym, caller_pkg, &[]);
        }
    }

    Ok(())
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
    for d in dirs {
        let candidate = Path::new(&d).join(rel);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    if Path::new(rel).is_file() {
        return Some(rel.to_owned());
    }
    None
}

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
        if short.starts_with(':') {
            // Export tag from `%EXPORT_TAGS`
            let tag = &short[1..];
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
                    }
                }
            }
            continue;
        }
        let sym = vm.interner.intern(short);
        if let Some(code) = vm.find_sub_in_pkg(from_pkg, sym) {
            vm.set_sub_val(to_pkg, sym, code);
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

fn register_native_module(vm: &mut Vm, name: &str) -> bool {
    let pkg = vm.interner.intern(name);
    match name {
        "Exporter" => {
            register_native(vm, pkg, "import", exporter_import, false);
            true
        }
        "re" => {
            register_native(vm, pkg, "is_regexp", re_is_regexp, false);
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
        "POSIX" => {
            register_native(vm, pkg, "floor", posix_floor, true);
            register_native(vm, pkg, "ceil", posix_ceil, true);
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
            true
        }
        "File::Path" => {
            register_native(vm, pkg, "make_path", fp_make_path, false);
            register_native(vm, pkg, "remove_tree", fp_remove_tree, false);
            true
        }
        "Cwd" => {
            register_native(vm, pkg, "getcwd", cwd_getcwd, true);
            register_native(vm, pkg, "abs_path", cwd_abs_path, true);
            true
        }
        "Data::Dumper" => {
            register_native(vm, pkg, "Dumper", dd_dumper, true);
            true
        }
        "utf8" => {
            register_native(vm, pkg, "native_to_unicode", utf8_identity, false);
            register_native(vm, pkg, "unicode_to_native", utf8_identity, false);
            register_native(vm, pkg, "is_utf8", utf8_true, false);
            register_native(vm, pkg, "upgrade", utf8_identity, false);
            register_native(vm, pkg, "downgrade", utf8_identity, false);
            register_native(vm, pkg, "encode", utf8_identity, false);
            register_native(vm, pkg, "decode", utf8_identity, false);
            true
        }
        "Config" => {
            let cfg_hash = vm.get_global_hash(pkg, SymId::MAIN);
            let _ = cfg_hash;
            let cfg_sym = vm.interner.intern("Config");
            let hid = vm.get_global_hash(pkg, cfg_sym);
            let pairs = [
                ("osname", std::env::consts::OS),
                ("archname", std::env::consts::ARCH),
                ("path_sep", ":"),
                ("exe_ext", ""),
                ("useperlio", "define"),
                ("useithreads", ""),
                ("d_symlink", "define"),
                ("d_readlink", "define"),
                ("d_fork", "define"),
                ("d_alarm", "define"),
                ("ivsize", "8"),
                ("nvsize", "8"),
                ("ptrsize", "8"),
                ("version", "5.34.1"),
                ("extensions", ""),
                ("sig_name", "ZERO HUP INT QUIT ILL TRAP ABRT EMT FPE KILL BUS SEGV SYS PIPE ALRM TERM"),
            ];
            for (k, v) in pairs {
                let val = vm.heap.alloc_str_slice(v);
                if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(hid) {
                    m.insert(k.to_owned(), val);
                }
            }
            register_native(vm, pkg, "import", config_import, false);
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
    let to_pkg = vm.caller_package();
    export_symbols(vm, from_pkg, to_pkg, &args[1..]);
    Ok(Value::ONE)
}

// =========================================================================
// Scalar::Util
// =========================================================================

fn su_blessed(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(t) = v.as_ref_target(&vm.heap) else {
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
    let Some(t) = v.as_ref_target(&vm.heap) else {
        return Ok(Value::UNDEF);
    };
    Ok(vm.heap.alloc_str_slice(vm.heap.reftype_str(t)))
}

fn su_refaddr(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(t) = v.as_ref_target(&vm.heap) else {
        return Ok(Value::UNDEF);
    };
    Ok(Value::from_i48_unchecked(t.0 as i64 + 0x1000_0000))
}

fn su_weaken(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    let Some(id) = v.as_heap() else {
        return Ok(Value::UNDEF);
    };
    let target_opt = match vm.heap.get(id) {
        Some(HeapObj::Ref(t)) => Some(*t),
        _ => None,
    };
    if let Some(target) = target_opt {
        let gen = vm.heap.slot_gen(target);
        if let Some(HeapObj::Ref(_)) = vm.heap.get(id) {
            if let Some(slot) = vm.heap.slot_mut(id) {
                slot.obj = HeapObj::WeakRef(target, gen);
            }
            vm.heap.release_id(target);
        }
    }
    Ok(Value::UNDEF)
}

fn su_isweak(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::ZERO);
    };
    let is_w = v
        .as_heap()
        .map(|id| matches!(vm.heap.get(id), Some(HeapObj::WeakRef(_, _))))
        .unwrap_or(false);
    Ok(if is_w { Value::ONE } else { vm.heap.alloc_str(String::new()) })
}

fn su_unweaken(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::UNDEF);
    };
    if let Some(id) = v.as_heap() {
        let target_opt = match vm.heap.get(id) {
            Some(HeapObj::WeakRef(t, g)) if vm.heap.is_alive_gen(*t, *g) => Some(*t),
            _ => None,
        };
        if let Some(target) = target_opt {
            vm.heap.retain_id(target);
            if let Some(slot) = vm.heap.slot_mut(id) {
                slot.obj = HeapObj::Ref(target);
            }
        }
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

fn lu_sum(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    if args.is_empty() { return Ok(Value::UNDEF); }
    let mut s = 0.0;
    for v in args { s += v.to_f64(&vm.heap); }
    Ok(vm.num_to_value(s))
}

fn lu_sum0(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut s = 0.0;
    for v in args { s += v.to_f64(&vm.heap); }
    Ok(vm.num_to_value(s))
}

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

fn hr_time(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
    Ok(Value::from_f64(t))
}

fn hr_gettimeofday(vm: &mut Vm, _args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    if ctx == Context::List {
        vm.list_buf.clear();
        vm.list_buf.push(Value::from_i64(d.as_secs() as i64, &mut vm.heap));
        vm.list_buf.push(Value::from_i64(d.subsec_micros() as i64, &mut vm.heap));
        Ok(Value::from_i48_unchecked(2))
    } else {
        Ok(Value::from_f64(d.as_secs_f64()))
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
    let t1 = args.get(1).map(|&v| to_sec(vm, v)).unwrap_or_else(|| {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64()
    });
    Ok(Value::from_f64(t1 - t0))
}

fn hr_sleep(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let secs = args.first().map(|v| v.to_f64(&vm.heap)).unwrap_or(0.0);
    if secs > 0.0 {
        std::thread::sleep(std::time::Duration::from_secs_f64(secs));
    }
    Ok(Value::from_f64(secs))
}

fn hr_usleep(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let us = args.first().map(|v| v.to_f64(&vm.heap)).unwrap_or(0.0);
    if us > 0.0 {
        std::thread::sleep(std::time::Duration::from_micros(us as u64));
    }
    Ok(Value::from_f64(us))
}

fn posix_floor(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let n = args.first().map(|v| v.to_f64(&vm.heap)).unwrap_or(0.0).floor();
    Ok(vm.num_to_value(n))
}

fn posix_ceil(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let n = args.first().map(|v| v.to_f64(&vm.heap)).unwrap_or(0.0).ceil();
    Ok(vm.num_to_value(n))
}

// =========================================================================
// Native Zero-Intermediate-Alloc JSON Codec
// =========================================================================

fn json_new(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let pkg_name = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_else(|| "JSON".to_owned());
    let pkg = vm.interner.intern(&pkg_name);
    let hid = vm.heap.alloc(HeapObj::Hash(PerlHash::new()));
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
        if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(id) {
            m.insert("canonical".to_owned(), Value::from_bool(flag));
        }
    }
    vm.heap.retain(self_v);
    Ok(self_v)
}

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

fn json_encode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    let mut out = String::new();
    write_json(vm, v, &mut out, false, false, 0);
    Ok(vm.heap.alloc_str(out))
}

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
    let mut out = String::new();
    write_json(vm, val, &mut out, canonical, pretty, 0);
    if pretty {
        out.push('\n');
    }
    Ok(vm.heap.alloc_str(out))
}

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
        out.push_str(&i.to_string());
        return;
    }
    if let Some(f) = v.as_float() {
        out.push_str(&crate::value::format_perl_float(f));
        return;
    }
    if let Some(id) = v.as_heap() {
        match vm.heap.get(id) {
            Some(HeapObj::BigInt(i)) => out.push_str(&i.to_string()),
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
            let mut entries = map.entries_vec();
            if canonical {
                entries.sort_by(|a, b| a.0.cmp(&b.0));
            }
            out.push('{');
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
            out.push('}');
        }
        _ => out.push_str("null"),
    }
}

fn write_json_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            other => out.push(other),
        }
    }
    out.push('"');
}

fn json_decode(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let mut p = JsonParser { bytes: s.as_bytes(), pos: 0 };
    p.parse_value(vm)
}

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
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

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

fn carp_warn(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut m = String::new();
    for a in args {
        m.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
    }
    eprintln!("{} at {} line {}.", m, vm.current_file(), vm.current_line());
    Ok(Value::ONE)
}

fn carp_die(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut m = String::new();
    for a in args {
        m.push_str(&a.to_perl_string(&vm.heap, &vm.interner));
    }
    Err(format!("{} at {} line {}.\n", m, vm.current_file(), vm.current_line()))
}

fn fb_basename(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let p = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let base = Path::new(&p)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(vm.heap.alloc_str(base))
}

fn fb_dirname(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let p = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let dir = Path::new(&p)
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".".to_owned());
    Ok(vm.heap.alloc_str(dir))
}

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

fn fs_curdir(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(vm.heap.alloc_str_slice("."))
}

fn fs_updir(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(vm.heap.alloc_str_slice(".."))
}

fn fp_make_path(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut n = 0i64;
    for a in args {
        let p = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if fs::create_dir_all(&p).is_ok() { n += 1; }
    }
    Ok(Value::from_i48_unchecked(n))
}

fn fp_remove_tree(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut n = 0i64;
    for a in args {
        let p = a.to_perl_string(&vm.heap, &vm.interner).into_owned();
        if fs::remove_dir_all(&p).is_ok() { n += 1; }
    }
    Ok(Value::from_i48_unchecked(n))
}

fn cwd_getcwd(vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let s = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(vm.heap.alloc_str(s))
}

fn cwd_abs_path(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let p = args.first().map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_else(|| ".".to_owned());
    match fs::canonicalize(&p) {
        Ok(c) => Ok(vm.heap.alloc_str(c.to_string_lossy().into_owned())),
        Err(_) => Ok(Value::UNDEF),
    }
}

fn dd_dumper(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let mut out = String::new();
    for (i, &v) in args.iter().enumerate() {
        out.push_str(&format!("$VAR{} = ", i + 1));
        format_dump(vm, v, &mut out, 0);
        out.push_str(";\n");
    }
    Ok(vm.heap.alloc_str(out))
}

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

fn utf8_identity(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let v = args.first().copied().unwrap_or(Value::UNDEF);
    vm.heap.retain(v);
    Ok(v)
}

fn utf8_true(_vm: &mut Vm, _args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    Ok(Value::ONE)
}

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

fn tm_is_deeply(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let a = args.first().copied().unwrap_or(Value::UNDEF);
    let b = args.get(1).copied().unwrap_or(Value::UNDEF);
    let name = args.get(2).map(|v| v.to_perl_string(&vm.heap, &vm.interner).into_owned()).unwrap_or_default();
    let ok = deep_eq(vm, a, b);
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
    let _ = std::io::Write::write_all(&mut std::io::stderr(), m.as_bytes());
    Ok(Value::ONE)
}

fn re_is_regexp(vm: &mut Vm, args: Vec<Value>, _ctx: Context) -> VmResult<Value> {
    let Some(&v) = args.first() else {
        return Ok(Value::FALSE);
    };
    let is_re = if let Some(tid) = v.as_ref_target(&vm.heap) {
        matches!(vm.heap.get(tid), Some(HeapObj::Regex(_)))
            || vm.heap.blessed(tid).map(|s| vm.interner.resolve(s) == "Regexp").unwrap_or(false)
    } else if let Some(id) = v.as_heap() {
        matches!(vm.heap.get(id), Some(HeapObj::Regex(_)))
    } else {
        false
    };
    Ok(if is_re { Value::ONE } else { Value::FALSE })
}
