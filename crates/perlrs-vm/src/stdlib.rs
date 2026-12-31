use std::sync::OnceLock;

use crate::bytecode::Context;
use crate::gc::GcId;
use crate::intern::SymId;
use crate::value::Value;
use crate::vm::{NativeFn, Vm, VmResult};

#[derive(Copy, Clone)]
pub struct StdlibHooks {
    pub mark_utf8_str_val: fn(&Vm, Value),
    pub is_utf8_flagged: fn(&Vm, Value) -> bool,
    pub require_module: fn(&mut Vm, &str) -> VmResult<()>,
    pub load_module: fn(&mut Vm, &str, bool, Option<Vec<Value>>, SymId) -> VmResult<()>,
    pub native_wants_lvalue: fn(NativeFn) -> bool,
    pub native_skips_taint_propagation: fn(NativeFn) -> bool,
    pub native_reads_implicit_underscore: fn(NativeFn) -> bool,
    pub ensure_perlio_layer_nowarnings: fn(&mut Vm),
    pub ensure_core_version_loaded: fn(&mut Vm),
    pub find_file_in_inc: fn(&Vm, &str) -> Option<String>,
    pub format_cant_locate_error: fn(&Vm, &str) -> String,
    pub titlecase_char_string: fn(char) -> String,
    pub universal_version: fn(&mut Vm, Vec<Value>, Context) -> VmResult<Value>,
    pub expand_user_props: fn(&mut Vm, &str, bool, SymId) -> VmResult<Option<String>>,
    pub filter_util_push_stream: fn(&mut Vm, String),
    pub filter_util_set_stream_source: fn(&mut Vm, &str),
    pub filter_util_pop_stream: fn(&mut Vm),
    pub filter_util_has_active_filters: fn(&Vm) -> bool,
    pub filter_util_drain_filtered: fn(&mut Vm) -> VmResult<String>,
    pub shared_sync_readonly: fn(&Vm, GcId, bool),
    pub shared_is_readonly: fn(&Vm, GcId) -> bool,
    pub shared_is_hash_locked: fn(&Vm, GcId) -> bool,
    pub shared_hash_contains_key: fn(&Vm, GcId, &str) -> Option<bool>,
    pub shared_sync_hash_readonly_key: fn(&Vm, GcId, &str, bool),
    pub shared_is_hash_key_readonly: fn(&Vm, GcId, &str) -> bool,
    pub shared_check_hash_read_allowed: fn(&Vm, GcId, &str) -> VmResult<()>,
    pub shared_check_hash_write_allowed: fn(&Vm, GcId, &str) -> VmResult<()>,
    pub shared_check_hash_delete_allowed: fn(&Vm, GcId, &str) -> VmResult<()>,
    pub shared_check_hash_clear_allowed: fn(&Vm, GcId) -> VmResult<()>,
    pub shared_array_len: fn(&Vm, GcId) -> Option<usize>,
    pub shared_sync_array_readonly_elem: fn(&mut Vm, GcId, usize, bool) -> VmResult<()>,
    pub shared_is_array_elem_readonly: fn(&Vm, GcId, usize) -> bool,
    pub bytes_length: fn(&mut Vm, Vec<Value>, Context) -> VmResult<Value>,
    pub bytes_substr: fn(&mut Vm, Vec<Value>, Context) -> VmResult<Value>,
    pub bytes_index: fn(&mut Vm, Vec<Value>, Context) -> VmResult<Value>,
    pub bytes_rindex: fn(&mut Vm, Vec<Value>, Context) -> VmResult<Value>,
    pub bytes_chr: fn(&mut Vm, Vec<Value>, Context) -> VmResult<Value>,
    pub bytes_ord: fn(&mut Vm, Vec<Value>, Context) -> VmResult<Value>,
}

static HOOKS: OnceLock<StdlibHooks> = OnceLock::new();

pub fn register_hooks(hooks: StdlibHooks) {
    let _ = HOOKS.set(hooks);
}

#[inline]
fn hooks() -> &'static StdlibHooks {
    HOOKS
        .get()
        .expect("perlrs stdlib hooks must be registered before VM stdlib calls")
}

#[inline]
pub fn mark_utf8_str_val(vm: &Vm, v: Value) {
    if let Some(h) = HOOKS.get() {
        (h.mark_utf8_str_val)(vm, v);
    }
}

#[inline]
pub fn is_utf8_flagged(vm: &Vm, v: Value) -> bool {
    match HOOKS.get() {
        Some(h) => (h.is_utf8_flagged)(vm, v),
        None => false,
    }
}

#[cold]
#[inline(never)]
pub fn require_module(vm: &mut Vm, mod_name: &str) -> VmResult<()> {
    (hooks().require_module)(vm, mod_name)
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
    (hooks().load_module)(vm, mod_name, negated, args, caller_pkg)
}

#[inline]
pub fn native_wants_lvalue(f: NativeFn) -> bool {
    match HOOKS.get() {
        Some(h) => (h.native_wants_lvalue)(f),
        None => false,
    }
}

#[inline]
pub fn native_skips_taint_propagation(f: NativeFn) -> bool {
    match HOOKS.get() {
        Some(h) => (h.native_skips_taint_propagation)(f),
        None => false,
    }
}

#[inline]
pub fn native_reads_implicit_underscore(f: NativeFn) -> bool {
    match HOOKS.get() {
        Some(h) => (h.native_reads_implicit_underscore)(f),
        None => false,
    }
}

#[cold]
#[inline(never)]
pub fn ensure_perlio_layer_nowarnings(vm: &mut Vm) {
    (hooks().ensure_perlio_layer_nowarnings)(vm)
}

#[cold]
#[inline(never)]
pub fn ensure_core_version_loaded(vm: &mut Vm) {
    (hooks().ensure_core_version_loaded)(vm)
}

#[cold]
#[inline(never)]
pub fn find_file_in_inc(vm: &Vm, rel: &str) -> Option<String> {
    (hooks().find_file_in_inc)(vm, rel)
}

#[cold]
#[inline(never)]
pub fn format_cant_locate_error(vm: &Vm, inc_key: &str) -> String {
    (hooks().format_cant_locate_error)(vm, inc_key)
}

#[cold]
#[inline(never)]
pub fn titlecase_char_string(c: char) -> String {
    (hooks().titlecase_char_string)(c)
}

#[cold]
#[inline(never)]
pub fn universal_version(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    (hooks().universal_version)(vm, args, ctx)
}

#[cold]
#[inline(never)]
pub fn expand_user_props(
    vm: &mut Vm,
    pat: &str,
    folded: bool,
    compiling_pkg: SymId,
) -> VmResult<Option<String>> {
    match HOOKS.get() {
        Some(h) => (h.expand_user_props)(vm, pat, folded, compiling_pkg),
        None => Ok(None),
    }
}

#[cold]
#[inline(never)]
pub fn filter_util_push_stream(vm: &mut Vm, remaining_source: String) {
    if let Some(h) = HOOKS.get() {
        (h.filter_util_push_stream)(vm, remaining_source);
    }
}

#[cold]
#[inline(never)]
pub fn filter_util_set_stream_source(vm: &mut Vm, remaining_source: &str) {
    if let Some(h) = HOOKS.get() {
        (h.filter_util_set_stream_source)(vm, remaining_source);
    }
}

#[cold]
#[inline(never)]
pub fn filter_util_pop_stream(vm: &mut Vm) {
    if let Some(h) = HOOKS.get() {
        (h.filter_util_pop_stream)(vm);
    }
}

#[cold]
#[inline(never)]
pub fn filter_util_has_active_filters(vm: &Vm) -> bool {
    match HOOKS.get() {
        Some(h) => (h.filter_util_has_active_filters)(vm),
        None => false,
    }
}

#[cold]
#[inline(never)]
pub fn filter_util_drain_filtered(vm: &mut Vm) -> VmResult<String> {
    match HOOKS.get() {
        Some(h) => (h.filter_util_drain_filtered)(vm),
        None => Ok(String::new()),
    }
}

/// Extension-state key storing unforgeable `threads::shared` internal tie proxy capabilities.
pub const EXT_KEY_SHARED_PROXY_CAPS: &str = "ts_proxy_caps";
pub type SharedProxyCapMap =
    std::collections::HashMap<(crate::gc::GcId, u32), (u64, u8, crate::gc::GcId)>;

/// Returns true if `tie_obj` is a genuine internal `threads::shared` proxy
/// (`_Scalar`/`_Array`/`_Hash`) that must be hidden from Perl's `tied()` / `untie()` builtins.
#[cold]
#[inline(never)]
pub fn is_internal_shared_proxy(vm: &Vm, tie_obj: Value) -> bool {
    let Some(pid) = tie_obj.as_blessable_or_target(&vm.heap) else {
        return false;
    };
    let pgen = vm.heap.gen_of(pid);
    vm.ext_state::<SharedProxyCapMap>(EXT_KEY_SHARED_PROXY_CAPS)
        .is_some_and(|m| m.contains_key(&(pid, pgen)))
}

#[cold]
#[inline(never)]
pub fn shared_sync_readonly(vm: &Vm, tid: GcId, want_ro: bool) {
    if let Some(h) = HOOKS.get() {
        (h.shared_sync_readonly)(vm, tid, want_ro);
    }
}

#[cold]
#[inline(never)]
pub fn shared_is_readonly(vm: &Vm, tid: GcId) -> bool {
    match HOOKS.get() {
        Some(h) => (h.shared_is_readonly)(vm, tid),
        None => false,
    }
}

#[cold]
#[inline(never)]
pub fn shared_is_hash_locked(vm: &Vm, hid: GcId) -> bool {
    match HOOKS.get() {
        Some(h) => (h.shared_is_hash_locked)(vm, hid),
        None => false,
    }
}

#[cold]
#[inline(never)]
pub fn shared_hash_contains_key(vm: &Vm, hid: GcId, key: &str) -> Option<bool> {
    match HOOKS.get() {
        Some(h) => (h.shared_hash_contains_key)(vm, hid, key),
        None => None,
    }
}

#[cold]
#[inline(never)]
pub fn shared_sync_hash_readonly_key(vm: &Vm, hid: GcId, key: &str, want_ro: bool) {
    if let Some(h) = HOOKS.get() {
        (h.shared_sync_hash_readonly_key)(vm, hid, key, want_ro);
    }
}

#[cold]
#[inline(never)]
pub fn shared_array_len(vm: &Vm, aid: GcId) -> Option<usize> {
    match HOOKS.get() {
        Some(h) => (h.shared_array_len)(vm, aid),
        None => None,
    }
}

#[cold]
#[inline(never)]
pub fn shared_sync_array_readonly_elem(
    vm: &mut Vm,
    aid: GcId,
    idx: usize,
    want_ro: bool,
) -> VmResult<()> {
    match HOOKS.get() {
        Some(h) => (h.shared_sync_array_readonly_elem)(vm, aid, idx, want_ro),
        None => Ok(()),
    }
}

#[cold]
#[inline(never)]
pub fn shared_is_array_elem_readonly(vm: &Vm, aid: GcId, idx: usize) -> bool {
    match HOOKS.get() {
        Some(h) => (h.shared_is_array_elem_readonly)(vm, aid, idx),
        None => false,
    }
}

#[cold]
#[inline(never)]
pub fn shared_is_hash_key_readonly(vm: &Vm, hid: GcId, key: &str) -> bool {
    match HOOKS.get() {
        Some(h) => (h.shared_is_hash_key_readonly)(vm, hid, key),
        None => false,
    }
}

#[cold]
#[inline(never)]
pub fn shared_check_hash_read_allowed(vm: &Vm, hid: GcId, key: &str) -> VmResult<()> {
    match HOOKS.get() {
        Some(h) => (h.shared_check_hash_read_allowed)(vm, hid, key),
        None => Ok(()),
    }
}

#[cold]
#[inline(never)]
pub fn shared_check_hash_write_allowed(vm: &Vm, hid: GcId, key: &str) -> VmResult<()> {
    match HOOKS.get() {
        Some(h) => (h.shared_check_hash_write_allowed)(vm, hid, key),
        None => Ok(()),
    }
}

#[cold]
#[inline(never)]
pub fn shared_check_hash_delete_allowed(vm: &Vm, hid: GcId, key: &str) -> VmResult<()> {
    match HOOKS.get() {
        Some(h) => (h.shared_check_hash_delete_allowed)(vm, hid, key),
        None => Ok(()),
    }
}

#[cold]
#[inline(never)]
pub fn shared_check_hash_clear_allowed(vm: &Vm, hid: GcId) -> VmResult<()> {
    match HOOKS.get() {
        Some(h) => (h.shared_check_hash_clear_allowed)(vm, hid),
        None => Ok(()),
    }
}

#[cold]
#[inline(never)]
pub fn bytes_length(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    (hooks().bytes_length)(vm, args, ctx)
}

#[cold]
#[inline(never)]
pub fn bytes_substr(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    (hooks().bytes_substr)(vm, args, ctx)
}

#[cold]
#[inline(never)]
pub fn bytes_index(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    (hooks().bytes_index)(vm, args, ctx)
}

#[cold]
#[inline(never)]
pub fn bytes_rindex(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    (hooks().bytes_rindex)(vm, args, ctx)
}

#[cold]
#[inline(never)]
pub fn bytes_chr(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    (hooks().bytes_chr)(vm, args, ctx)
}

#[cold]
#[inline(never)]
pub fn bytes_ord(vm: &mut Vm, args: Vec<Value>, ctx: Context) -> VmResult<Value> {
    (hooks().bytes_ord)(vm, args, ctx)
}
