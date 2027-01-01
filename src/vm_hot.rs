use std::any::Any;
use std::collections::HashMap;
use std::hash::BuildHasher;
#[cfg(all(unix, not(target_arch = "wasm32")))]
use std::path::Path;
use std::rc::Rc;

use crate::builtins;
use crate::bytecode::{warn_flags, CompiledSub, Context, GlobalSigil, LeafOp, Op, Reg, UpvalDesc};
use crate::compiler::BuiltinId;
use crate::gc::{GcId, Heap, HeapObj, PerlHash};
use crate::intern::SymId;
use crate::jit::CompiledLoop;
use crate::regex_engine::{CompiledRegex, RegexBackend};
use crate::value::{Value, INT48_MAX, INT48_MIN};
use crate::vm::*;

const fn small_str_const(bytes: &[u8]) -> Value {
    Value::from_ascii_small_str_const(bytes)
}

const SMALL_EMPTY: Value = small_str_const(b"");
const SMALL_NL: Value = small_str_const(b"\n");
const SMALL_ARRAY: Value = small_str_const(b"ARRAY");
const SMALL_HASH: Value = small_str_const(b"HASH");
const SMALL_CODE: Value = small_str_const(b"CODE");

#[inline(always)]
fn small_str_from_bytes(bytes: &[u8]) -> Value {
    Value::from_small_bytes(bytes).unwrap_or(Value::UNDEF)
}

#[inline(always)]
fn utf8_str_or_empty(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap_or("")
}

#[inline(always)]
fn pack_med_key(bytes: &[u8]) -> [u64; 2] {
    debug_assert!(bytes.len() <= 15);
    let mut raw = [0u8; 16];
    let len = bytes.len().min(15);
    raw[0] = (len + 1) as u8;
    raw[1..1 + len].copy_from_slice(&bytes[..len]);
    let lo = u64::from_ne_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let hi = u64::from_ne_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    [lo, hi]
}

#[derive(Default)]
struct AnchoredAsciiFilterCache {
    entry: Option<(String, bool, Option<[u64; 2]>)>,
}

#[inline]
fn ext_filter_cache_mut<'a>(
    vm_ext_state: &'a mut HashMap<&'static str, Box<dyn Any>>,
) -> &'a mut AnchoredAsciiFilterCache {
    vm_ext_state
        .entry("vm_hot::filter_cache")
        .or_insert_with(|| Box::new(AnchoredAsciiFilterCache::default()))
        .downcast_mut::<AnchoredAsciiFilterCache>()
        .expect("vm_hot::filter_cache type mismatch")
}

#[inline(always)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
fn parse_small_str_i48(v: Value) -> Option<i64> {
    let (b, l) = v.as_small_str()?;
    if l == 0 {
        return None;
    }
    let mut i = 0usize;
    let neg = if b[0] == b'-' {
        if l == 1 {
            return None;
        }
        i = 1;
        true
    } else {
        false
    };
    let mut acc: i64 = 0;
    while i < l {
        let d = b[i].wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc * 10 + d as i64;
        i += 1;
    }
    Some(if neg { -acc } else { acc })
}

const HOT_SLOW_ARR_ASSIGN: u8 = 1 << 0;
const HOT_SLOW_SPLIT_ARR: u8 = 1 << 1;
const HOT_SLOW_READLINE: u8 = 1 << 2;
const HOT_SLOW_COMMON_BUILTIN: u8 = 1 << 3;
const HOT_SLOW_MAP_HASHREF: u8 = 1 << 4;
const HOT_SLOW_RANGE_LIST: u8 = 1 << 5;
const HOT_SLOW_BLESS: u8 = 1 << 6;

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn compute_hot_slow_mask(
    has_tied_containers: bool,
    has_overloads: bool,
    has_readonly: bool,
    has_readonly_array_elems: bool,
    has_elem_ref_cells: bool,
    has_lvalue_substr: bool,
    has_deleted_array_slots: bool,
    has_tied_scalars: bool,
    enforce_limits: bool,
    has_heap_limit: bool,
    has_arr_limit: bool,
    has_str_limit: bool,
    has_isa_array: bool,
    has_taint: bool,
    has_restricted_hashes: bool,
    has_match_arrays: bool,
) -> u8 {
    let mut m = 0u8;
    let arr_mut = has_tied_containers
        || has_overloads
        || has_readonly
        || has_readonly_array_elems
        || has_elem_ref_cells
        || has_match_arrays;
    if arr_mut || has_lvalue_substr || has_deleted_array_slots {
        m |= HOT_SLOW_ARR_ASSIGN;
    }
    if arr_mut || has_heap_limit || has_arr_limit || has_str_limit {
        m |= HOT_SLOW_SPLIT_ARR;
    }
    if arr_mut || has_tied_scalars {
        m |= HOT_SLOW_READLINE;
    }
    if has_overloads
        || has_tied_scalars
        || has_tied_containers
        || has_readonly
        || has_readonly_array_elems
        || has_elem_ref_cells
        || has_isa_array
        || has_match_arrays
    {
        m |= HOT_SLOW_COMMON_BUILTIN;
    }
    if enforce_limits || has_readonly || has_tied_containers || has_heap_limit || has_arr_limit {
        m |= HOT_SLOW_MAP_HASHREF;
    }
    if has_taint || has_heap_limit || has_arr_limit {
        m |= HOT_SLOW_RANGE_LIST;
    }
    if has_readonly || has_restricted_hashes || has_match_arrays {
        m |= HOT_SLOW_BLESS;
    }
    m
}

#[inline(always)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
fn fast_val_as_i48_hot(v: Value, heap: &Heap) -> Option<i64> {
    if let Some(i) = v.as_inline_int() {
        return Some(i);
    }
    if v.is_small_str() {
        return parse_small_str_i48(v);
    }
    if v.is_undef() || v.is_false_singleton() {
        return Some(0);
    }
    fast_val_as_i48(v, heap)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
pub fn run_loop_inner_hot(vm: &mut Vm, stop_depth: usize) -> VmResult<Value> {
    vm.run_loop_inner_impl(stop_depth)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
pub fn push_frame_from_list_buf_entry(
    vm: &mut Vm,
    func_id: u32,
    inv_opt: Option<Value>,
    upvalues: Vec<GcId>,
    dst_reg: Option<Reg>,
    ctx: Context,
) -> VmResult<()> {
    vm.push_frame_from_list_buf_hot(func_id, inv_opt, upvalues, dst_reg, ctx)
}

#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
pub fn pop_frame_entry(vm: &mut Vm) -> CallFrame {
    vm.pop_frame_hot()
}

trait VmHotExt {
    fn run_loop_inner_impl(&mut self, stop_depth: usize) -> VmResult<Value>;
    fn push_frame_from_list_buf_hot(
        &mut self,
        func_id: u32,
        inv_opt: Option<Value>,
        upvalues: Vec<GcId>,
        dst_reg: Option<Reg>,
        ctx: Context,
    ) -> VmResult<()>;
    fn pop_frame_hot(&mut self) -> CallFrame;
}

#[cold]
#[inline(never)]
fn check_limits_cold(
    local_steps: &mut u64,
    max_steps: u64,
    max_heap_bytes: usize,
    heap: &mut Heap,
    list_buf_cap: usize,
    extra_vm_bytes: usize,
) -> Option<&'static str> {
    *local_steps = local_steps.saturating_add(1);
    if *local_steps > max_steps {
        return Some("Execution step limit exceeded\n");
    }
    if max_heap_bytes != 0 {
        if (*local_steps & 0x7FF) == 0 {
            heap.resync_container_bytes();
        }
        let total = heap
            .estimated_heap_bytes()
            .saturating_add(list_buf_cap.saturating_mul(std::mem::size_of::<Value>()))
            .saturating_add(extra_vm_bytes);
        if total > max_heap_bytes {
            return Some("Out of memory: heap byte limit exceeded\n");
        }
    }
    None
}

impl VmHotExt for Vm {
    #[inline(always)]
    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    fn run_loop_inner_impl(&mut self, stop_depth: usize) -> VmResult<Value> {
        let mut last_ret = Value::UNDEF;
        if stop_depth == 0 {
            if self.has_arg_lvalue_writer && !vm_actually_may_write_arg_lvalue_cold(self) {
                self.has_arg_lvalue_writer = false;
                self.has_perl_arg_lvalue_writer = false;
                detect_forward_methods_for_safe_args_cold(self);
            } else if self.has_perl_arg_lvalue_writer && !vm_perl_subs_may_write_arg_lvalue_cold(self) {
                self.has_perl_arg_lvalue_writer = false;
                detect_forward_methods_for_safe_args_cold(self);
            }
        }

        loop {
            if self.frames.len() <= stop_depth {
                return Ok(last_ret);
            }
            // Fast frame snapshot kept in local registers across non-call ops.
            let mut fidx = self.frames.len() - 1;
            let mut ip = self.frame_at(fidx).ip;
            let mut arg_base_out = self.frame_at(fidx).arg_base;
            let mut arg_len_out = self.frame_at(fidx).arg_len;
            let mut list_written_out = self.list_written;
            let max_steps = self.budget.max_steps;
            let max_heap_bytes = self.heap.max_heap_bytes;
            let enforce_limits = max_steps != u64::MAX || max_heap_bytes != 0;
            let mut local_steps = self.steps_executed;
            let mut budget_err: Option<&'static str> = None;
            let op = {
                let subs = &self.subs;
                let mut sub = &subs[self.frame_at(fidx).func_id as usize];
                let mut ops = &sub.ops;
                let vm_uses_match_vars = self.uses_match_vars;
                let main_stash_id = if !self.const_subs.is_empty() {
                    self.get_global_hash_opt(SymId::MAIN, SymId::EMPTY)
                } else {
                    None
                };
                let warn_flag_on = self.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&self.heap);
                let next_call_lvalue = self.next_call_lvalue;
                let has_deleted_bindings = self.has_deleted_call_bindings();
                let has_readonly = !self.readonly_ids.is_empty();
                let has_utf8_flagged = !self.utf8_flagged.is_empty();
                let has_qr_interp_closures = self.qr_interp_closures.as_ref().is_some_and(|m| !m.is_empty());
                let mut extra_vm_bytes = if max_heap_bytes != 0 {
                    self.extra_vm_bytes()
                } else {
                    0
                };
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
                let argv_io_opt = if self.local_undo.iter().all(|u| matches!(u, LocalUndo::MatchState { .. })) {
                    self.argv_io
                } else {
                    None
                };
                let cached_split_arr = &mut self.cached_split_arr;
                let sysops = self.sysops.as_ref();
                let max_arr_len = self.budget.max_arr_len;
                let max_str_bytes = self.budget.max_str_bytes;
                let vm_ext_state = &mut self.vm_ext_state;
                let mut last_non_jit_back_ip: usize = usize::MAX;
                let nl_val = SMALL_NL;
                let scalar_ic4 = &self.scalar_ic4;
                let container_ic4 = &self.container_ic4;
                let method_ic16 = &self.method_ic16;
                let method_ic16_epoch = self.method_ic16_epoch;
                let sub_ic16 = &self.sub_ic16;
                let sub_ic16_epoch = self.sub_ic16_epoch;
                let upval_vec_pool = &mut self.upval_vec_pool;
                let local_undo = &mut self.local_undo;
                let local_marks = &mut self.local_marks;
                let match_saved_depth = self.match_saved_depth;
                let disable_jit = self.disable_jit || enforce_limits;
                let isa_epoch = self.isa_epoch;
                let has_overloads = !self.overloads.is_empty() || self.taint_mode != 0;
                let has_malformed_utf8 = Self::has_malformed_utf8_strs();
                let has_tied_scalars = !self.tied_scalars.is_empty();
                let readonly_ids = &self.readonly_ids;
                let has_readonly_array_elems = !self.readonly_array_elems.is_empty();
                let has_elem_ref_cells = !self.elem_ref_cells.is_empty();
                let has_lvalue_substr = self.has_lvalue_substr;
                let has_tied_containers = !self.tied_arrays.is_empty() || !self.tied_hashes.is_empty();
                let has_hash_utf8_keys = self.hash_utf8_keys.as_ref().is_some_and(|m| !m.is_empty());
                let has_deleted_array_slots = !self.deleted_array_slots.is_empty();
                let has_named_captures = self.plus_hash_id != GcId(u32::MAX)
                    || self.minus_hash_id != GcId(u32::MAX)
                    || self.capture_hash_id != GcId(u32::MAX)
                    || self.capture_all_hash_id != GcId(u32::MAX);
                let has_dirty_named_hashes = self.named_hashes_dirty;
                let has_dirty_capture_arr = self.caret_capture_dirty;
                let has_stash_hashes = !self.stash_hashes.is_empty()
                    || has_named_captures
                    || has_dirty_named_hashes
                    || !self.readonly_hash_keys.is_empty()
                    || !self.restricted_hashes.is_empty()
                    || !self.readonly_ids.is_empty()
                    || self.os_err_hash_id != GcId(u32::MAX);
                let has_sig_handlers = self.has_sig_handlers;
                let db_sub_active = self.db_sub_active;
                let has_arg_lvalue_writer = self.has_arg_lvalue_writer;
                let has_perl_arg_lvalue_writer = self.has_perl_arg_lvalue_writer;
                let try_stack = &self.try_stack;
                let sig_hash_id = self.sig_hash_id;
                let env_hash_id = self.env_hash_id;
                let isa_array_mask = self.isa_array_mask;
                let hot_slow_mask = compute_hot_slow_mask(
                    has_tied_containers,
                    has_overloads,
                    has_readonly,
                    has_readonly_array_elems,
                    has_elem_ref_cells,
                    has_lvalue_substr,
                    has_deleted_array_slots,
                    has_tied_scalars,
                    enforce_limits,
                    max_heap_bytes != 0,
                    max_arr_len < 16 * 1024 * 1024,
                    max_str_bytes < 128 * 1024 * 1024,
                    isa_array_mask != 0,
                    self.taint_mode != 0,
                    !self.restricted_hashes.is_empty(),
                    self.plus_arr_id != GcId(u32::MAX)
                        || self.minus_arr_id != GcId(u32::MAX)
                        || self.capture_arr_id != GcId(u32::MAX),
                );
                let mut ops_len = ops.len();
                loop {
                    if ip >= ops_len {
                        break None;
                    }
                    if enforce_limits {
                        if let Some(err) = check_limits_cold(
                            &mut local_steps,
                            max_steps,
                            max_heap_bytes,
                            heap,
                            list_buf.capacity(),
                            extra_vm_bytes,
                        ) {
                            budget_err = Some(err);
                            break None;
                        }
                    }
                    let cur_op = ops[ip];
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
                            if has_tied_containers {
                                break Some(cur_op);
                            }
                            let slot = &mut regs[reg as usize];
                            let old = *slot;
                            *slot = Value::UNDEF;
                            if old.is_heap() {
                                heap.release(old);
                                if !pos_map.is_empty() {
                                    pos_map.retain_alive(usize::MAX, heap);
                                }
                                if !heap.pending_destroys.is_empty() || has_tied_scalars {
                                    break Some(Op::DrainDestroys);
                                }
                            }
                        }
                        Op::ClearRegs { start, count } => {
                            if has_tied_containers {
                                break Some(cur_op);
                            }
                            let s = start as usize;
                            let e = s + count as usize;
                            let mut released_any = false;
                            for r in (s..e).rev() {
                                let slot = &mut regs[r];
                                let old = *slot;
                                *slot = Value::UNDEF;
                                if old.is_heap() {
                                    released_any = true;
                                    heap.release(old);
                                }
                            }
                            if !pos_map.is_empty() {
                                pos_map.retain_alive(usize::MAX, heap);
                            }
                            if released_any && has_tied_scalars {
                                break Some(Op::DrainDestroys);
                            }
                            if !heap.pending_destroys.is_empty()
                                || heap.purple_len() >= heap.cycle_threshold()
                            {
                                break Some(Op::DrainDestroys);
                            }
                            continue;
                        }
                        Op::ClearRegsKeepStr { start, count } => {
                            if has_tied_containers {
                                break Some(cur_op);
                            }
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
                                    || has_tied_scalars
                                    || heap.purple_len() >= heap.cycle_threshold())
                            {
                                break Some(Op::DrainDestroys);
                            }
                            continue;
                        }
                        Op::DrainDestroys => {
                            if !has_tied_scalars
                                && !has_tied_containers
                                && !has_qr_interp_closures
                                && heap.pending_destroys.is_empty()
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
                            if list_buf.len() >= max_arr_len
                                || (max_heap_bytes != 0 && list_buf.len() == list_buf.capacity())
                            {
                                break Some(cur_op);
                            }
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
                            if len <= 8 && (len & 1) == 0 && fast_new_hash_ref_from_list(heap, list_buf, regs, dst) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::ModImm { dst, src, imm } if !has_overloads => {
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
                            if let Some(cid) = cv.as_heap() {
                                if !matches!(heap.get(cid), Some(HeapObj::ScalarCell(_))) {
                                    break Some(cur_op);
                                }
                            }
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
                                            if readonly_ids.is_empty()
                                                || readonly_ids.get(&cid).copied() != Some(heap.slot_gen(cid))
                                            {
                                                heap.cell_set(cid, Value::UNDEF);
                                            }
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
                            if !has_tied_containers
                                && ip + 4 < ops_len
                                && matches!(ops[ip], Op::NewArray { .. })
                                && try_new_array_from_list_peephole(ops, ip, dst, list_buf, regs, heap)
                            {
                                ip += 5;
                                continue;
                            }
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
                            if has_overloads || max_heap_bytes != 0 {
                                break Some(cur_op);
                            }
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
                                    hash_get_int_key(heap, id, ki)
                                } else if let Some(kid) = kv.as_heap() {
                                    heap.hash_get_by_str_id(id, kid)
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            if let Some(rv) = rv_opt {
                                if let Some(rid) = rv.as_heap() {
                                    if matches!(heap.get(rid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })) {
                                        break Some(cur_op);
                                    }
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
                                    if let Some(rid) = rv.as_heap() {
                                        if matches!(heap.get(rid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })) {
                                            break Some(cur_op);
                                        }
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
                            if key == u16::MAX || max_heap_bytes != 0 || has_tied_containers || has_tied_scalars || has_overloads || has_deleted_array_slots || has_readonly_array_elems || !pos_map.is_empty() {
                                break Some(cur_op);
                            }
                            let tv = regs[target as usize];
                            let kv = regs[key as usize];
                            if let (Some(tid), Some(idx)) = (tv.as_ref_target(heap).or_else(|| tv.as_heap()), kv.as_inline_int()) {
                                if !readonly_ids.is_empty() && readonly_ids.contains_key(&tid) {
                                    break Some(cur_op);
                                }
                                if (isa_array_mask & (1u64 << (tid.0 & 63))) != 0 {
                                    break Some(cur_op);
                                }
                                if idx >= 0 && (idx as usize) < 1_048_576 && (idx as usize) < max_arr_len {
                                    let u = idx as usize;
                                    let is_lv = match heap.get(tid) {
                                        Some(HeapObj::Array(arr)) => arr.get(u).and_then(|v| v.as_heap()).map(|eid| matches!(heap.get(eid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }))).unwrap_or(false),
                                        _ => false,
                                    };
                                    if is_lv {
                                        break Some(cur_op);
                                    }
                                    if let Some(HeapObj::Array(arr)) = heap.get_mut(tid) {
                                        if u > arr.len() {
                                            break Some(cur_op);
                                        }
                                        let vv = regs[val as usize];
                                        if u == arr.len() {
                                            arr.push(vv);
                                        } else {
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
                                        if vv.is_heap() {
                                            heap.retain(vv);
                                        }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::ArraySetImm { target, idx, val } => {
                            if max_heap_bytes != 0 || (idx as usize) >= max_arr_len || has_tied_containers || has_tied_scalars || has_overloads || has_deleted_array_slots || has_readonly_array_elems || !pos_map.is_empty() {
                                break Some(cur_op);
                            }
                            let tv = regs[target as usize];
                            if let Some(tid) = tv.as_ref_target(heap).or_else(|| tv.as_heap()) {
                                if !readonly_ids.is_empty() && readonly_ids.contains_key(&tid) {
                                    break Some(cur_op);
                                }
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
                                        if u > arr.len() {
                                            break Some(cur_op);
                                        }
                                        let vv = regs[val as usize];
                                        arr.push(vv);
                                        done_old = Some(Value::UNDEF);
                                    }
                                }
                                if let Some(eid) = need_lv_check {
                                    if matches!(heap.get(eid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })) {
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
                            if max_heap_bytes != 0 || has_tied_containers || has_tied_scalars || has_overloads || has_stash_hashes || !pos_map.is_empty() {
                                break Some(cur_op);
                            }
                            let kv = sub.const_str_vals[key_idx as usize];
                            let tv = regs[target as usize];
                            let vv = regs[val as usize];
                            if let Some(tid) = tv.as_heap().and_then(|id| heap.resolve_hash_id(id)) {
                                if tid == sig_hash_id || tid == env_hash_id {
                                    break Some(cur_op);
                                }
                                let done_old = if kv.is_small_str() {
                                    if let Some(HeapObj::Hash(m)) = heap.get_mut(tid) {
                                        Some(m.insert_small_key(kv, vv))
                                    } else {
                                        None
                                    }
                                } else if let Some(ks) = sub.const_strs.get(key_idx as usize) {
                                    if let Some(HeapObj::Hash(m)) = heap.get_mut(tid) {
                                        Some(m.insert_borrowed(ks, vv))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };
                                if let Some(old) = done_old {
                                    if vv.is_heap() {
                                        heap.retain(vv);
                                    }
                                    if let Some(ov) = old {
                                        if let Some(oid) = ov.as_heap() {
                                            if let Some(HeapObj::Glob(g)) = heap.get(oid) {
                                                if g.io.is_some() && g.io == self.last_read_io && !matches!(vv.as_heap().and_then(|id| heap.get(id)), Some(HeapObj::Glob(_))) {
                                                    self.last_read_io = None;
                                                }
                                            }
                                            heap.release(ov);
                                        }
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::ArrayGetImm { dst, target, idx } => {
                            if has_tied_containers || has_overloads || has_lvalue_substr || has_dirty_capture_arr {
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
                                    if let Some(rid) = rv.as_heap() {
                                        if matches!(heap.get(rid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })) {
                                            break Some(cur_op);
                                        }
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
                            if has_tied_containers || has_overloads || has_lvalue_substr || has_dirty_capture_arr {
                                break Some(cur_op);
                            }
                            let tv = regs[target as usize];
                            let kv = regs[key as usize];
                            if let (Some(tid), Some(idx)) = (tv.as_ref_target(heap).or_else(|| tv.as_heap()), kv.as_inline_int()) {
                                if idx >= 0 {
                                    if let Some(HeapObj::Array(arr)) = heap.get(tid) {
                                        let rv = arr.get(idx as usize).copied().unwrap_or(Value::UNDEF);
                                        if let Some(rid) = rv.as_heap() {
                                            if matches!(heap.get(rid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })) {
                                                break Some(cur_op);
                                            }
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
                            if fast_make_ref(heap, regs, dst, src) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::IndexSet { target, key, val, is_hash: true } => {
                            if max_heap_bytes != 0 || has_tied_containers || has_tied_scalars || has_overloads || has_stash_hashes || !pos_map.is_empty() {
                                break Some(cur_op);
                            }
                            let kv = regs[key as usize];
                            let kv = if let Some(ki) = kv.as_inline_int() {
                                let mut buf = [0u8; 24];
                                let len = write_i64_at_ptr(ki, buf.as_mut_ptr());
                                if len <= 6 {
                                    small_str_from_bytes(&buf[..len])
                                } else {
                                    kv
                                }
                            } else {
                                kv
                            };
                            let tv = regs[target as usize];
                            let vv = regs[val as usize];
                            if let Some(id) = tv.as_heap() {
                                if let Some(tid) = heap.resolve_hash_id(id) {
                                    if tid == sig_hash_id || tid == env_hash_id {
                                        break Some(cur_op);
                                    }
                                    let done_old = if kv.is_small_str() {
                                        if has_hash_utf8_keys {
                                            break Some(cur_op);
                                        }
                                        if let Some(HeapObj::Hash(m)) = heap.get_mut(tid) {
                                            Some(m.insert_small_key(kv, vv))
                                        } else {
                                            None
                                        }
                                    } else if let Some(kid) = kv.as_heap() {
                                        let maybe_utf8_latin1 = has_hash_utf8_keys
                                            || heap.slot(kid).is_some_and(|s| {
                                                (s.header.ascii_state
                                                    & (crate::gc::ObjHeader::ASCII_STATE_MASK
                                                        | crate::gc::ObjHeader::FLAG_UTF8))
                                                    != 1
                                                    && is_maybe_utf8_latin1_heap_key(heap, kid)
                                            });
                                        if maybe_utf8_latin1 {
                                            break Some(cur_op);
                                        }
                                        heap.hash_set_by_str_id(id, kid, vv)
                                    } else {
                                        None
                                    };
                                    if let Some(old) = done_old {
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
                                && !next_call_lvalue
                                && !db_sub_active
                                && !has_stash_hashes
                                && !has_readonly_array_elems
                                && !has_tied_containers
                                && max_heap_bytes == 0
                                && method_ic16_epoch == isa_epoch
                                && fast_call_method_leaf(
                                    heap,
                                    regs,
                                    list_buf,
                                    subs,
                                    method_ic16,
                                    dst,
                                    invocant,
                                    method,
                                    max_arr_len,
                                )
                            {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::Mul { dst, a, b } if !has_overloads => {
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
                                        let old = regs[dst as usize];
                                        if let Some(did) = old.as_heap() {
                                            if heap.rc_of(did) == 1 {
                                                if let Some(HeapObj::BigInt(ref mut bi)) = heap.get_mut(did) {
                                                    *bi = crate::gc::PackedI128::new(p as i128);
                                                    continue;
                                                }
                                            }
                                        }
                                        exec_mul_bigint_inplace(regs, dst, p, heap);
                                        continue;
                                    }
                                }
                            } else if va.is_float() || vb.is_float() {
                                if let (Some(fa), Some(fb)) = (fast_as_f64(va), fast_as_f64(vb)) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = fast_num_to_val(fa * fb);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            } else if !va.is_undef() && !vb.is_undef() {
                                if let (Some(ia), Some(ib)) = (fast_val_as_i48_hot(va, heap), fast_val_as_i48_hot(vb, heap)) {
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
                            }
                            break Some(cur_op);
                        }
                        Op::Add { dst, a, b } | Op::AddNoWarnLhs { dst, a, b } if !has_overloads => {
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
                            } else if va.is_float() || vb.is_float() {
                                if let (Some(fa), Some(fb)) = (fast_as_f64(va), fast_as_f64(vb)) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = fast_num_to_val(fa + fb);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            } else if !va.is_undef() && !vb.is_undef() {
                                if let (Some(ia), Some(ib)) = (
                                    fast_val_as_i48_hot(va, heap),
                                    fast_val_as_i48_hot(vb, heap),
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
                            }
                            break Some(cur_op);
                        }
                        Op::AddImm { dst, src, imm } if !has_overloads => {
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
                            } else if let Some(aid) = va.as_heap() {
                                if let Some(HeapObj::BigInt(bi)) = heap.get(aid) {
                                    if let Some(s) = bi.get().checked_add(imm as i128) {
                                        if s >= i64::MIN as i128 && s <= u64::MAX as i128 && !(INT48_MIN as i128..=INT48_MAX as i128).contains(&s) {
                                            let old = regs[dst as usize];
                                            if let Some(did) = old.as_heap() {
                                                if heap.rc_of(did) == 1 {
                                                    if let Some(HeapObj::BigInt(ref mut dbi)) = heap.get_mut(did) {
                                                        *dbi = crate::gc::PackedI128::new(s);
                                                        continue;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                if exec_add_imm_bigint_inplace(regs, dst, va, imm, heap) {
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Sub { dst, a, b } if !has_overloads => {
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
                            } else if va.is_float() || vb.is_float() {
                                if let (Some(fa), Some(fb)) = (fast_as_f64(va), fast_as_f64(vb)) {
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = fast_num_to_val(fa - fb);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Div { dst, a, b } if !has_overloads => {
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
                        Op::Neg { dst, src } if !has_overloads => {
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
                        Op::BitAnd { dst, a, b } if !has_overloads => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                if ia >= 0 && ib >= 0 {
                                    let r = ia & ib;
                                    if (INT48_MIN..=INT48_MAX).contains(&r) {
                                        let slot = &mut regs[dst as usize];
                                        let old = *slot;
                                        *slot = Value::from_i48_unchecked(r);
                                        if old.is_heap() { heap.release(old); }
                                        continue;
                                    }
                                }
                            } else if let (Some(aid), Some(ib)) = (va.as_heap(), vb.as_inline_int()) {
                                if let Some(HeapObj::BigInt(bi)) = heap.get(aid) {
                                    let r = (bi.get() as u64) & (ib as u64);
                                    if r <= INT48_MAX as u64 {
                                        let slot = &mut regs[dst as usize];
                                        let old = *slot;
                                        *slot = Value::from_i48_unchecked(r as i64);
                                        if old.is_heap() { heap.release(old); }
                                        continue;
                                    }
                                }
                                if exec_bitand_bigint(regs, dst, va, vb, heap) {
                                    continue;
                                }
                            } else if (va.is_heap() || vb.is_heap()) && exec_bitand_bigint(regs, dst, va, vb, heap) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::BitOr { dst, a, b } if !has_overloads => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                if ia >= 0 && ib >= 0 {
                                    let r = ia | ib;
                                    if (INT48_MIN..=INT48_MAX).contains(&r) {
                                        let slot = &mut regs[dst as usize];
                                        let old = *slot;
                                        *slot = Value::from_i48_unchecked(r);
                                        if old.is_heap() { heap.release(old); }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::BitXor { dst, a, b } if !has_overloads => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                if ia >= 0 && ib >= 0 {
                                    let r = ia ^ ib;
                                    if (INT48_MIN..=INT48_MAX).contains(&r) {
                                        let slot = &mut regs[dst as usize];
                                        let old = *slot;
                                        *slot = Value::from_i48_unchecked(r);
                                        if old.is_heap() { heap.release(old); }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Shr { dst, a, b } if !has_overloads => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                if ia >= 0 && (ib as u64) < 64 {
                                    let r = ((ia as u64) >> (ib as u32)) as i64;
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = Value::from_i48_unchecked(r);
                                    if old.is_heap() { heap.release(old); }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Shl { dst, a, b } if !has_overloads => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                if ia >= 0 && (ib as u64) < 48 {
                                    let u = ia as u64;
                                    let sh = ib as u32;
                                    let r = u << sh;
                                    if r <= INT48_MAX as u64 && (r >> sh) == u {
                                        let slot = &mut regs[dst as usize];
                                        let old = *slot;
                                        *slot = Value::from_i48_unchecked(r as i64);
                                        if old.is_heap() { heap.release(old); }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Inc { reg } if !has_overloads => {
                            let slot = &mut regs[reg as usize];
                            if let Some(i) = slot.as_inline_int() {
                                if i < INT48_MAX {
                                    *slot = Value::from_i48_unchecked(i + 1);
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::Dec { reg } if !has_overloads => {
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
                                            if try_for_int_step_jit_or_fast(
                                                disable_jit,
                                                jit_loops,
                                                compile_and_cache_jit_loop,
                                                jit_rejected,
                                                sub.id as usize,
                                                back_ip,
                                                loop_target as usize,
                                                ops,
                                                &sub.const_vals,
                                                regs,
                                                heap,
                                                !has_tied_containers && !has_overloads,
                                                idx,
                                                limit,
                                                step,
                                                inclusive,
                                                next,
                                                il,
                                                &mut last_non_jit_back_ip,
                                                &mut ip,
                                            ) {
                                                continue;
                                            }
                                        }
                                        ip = loop_target as usize;
                                    }
                                    if has_sig_handlers && sysops.has_pending_signals() {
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
                                if has_sig_handlers && sysops.has_pending_signals() {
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
                                    if !is_rej
                                        && try_jump_float_jit_cold(
                                            jit_loops,
                                            compile_and_cache_float_jit_loop,
                                            jit_rejected,
                                            jit_fid,
                                            back_ip,
                                            tgt,
                                            ops,
                                            &sub.const_vals,
                                            regs,
                                            heap,
                                        )
                                    {
                                        continue;
                                    }
                                }
                            } else if (has_lvalue_substr || has_readonly) && tgt > ip && local_marks.len() > frames[fidx].local_marks_len {
                                break Some(cur_op);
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
                                match heap.get(vid) {
                                    Some(HeapObj::WeakRef(tid, gen)) => heap.is_alive_gen(*tid, *gen),
                                    Some(HeapObj::Closure { func_id: u32::MAX, .. }) => false,
                                    _ => true,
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
                            let mut hit_cid: Option<GcId> = if sigil == GlobalSigil::Scalar
                                && pkg == SymId::MAIN
                                && name == SymId::UNDERSCORE
                            {
                                Some(underscore_cell)
                            } else {
                                None
                            };
                            if hit_cid.is_none() {
                                for e in container_ic4 {
                                    if e.0 == sigil && e.1 == pkg && e.2 == name {
                                        hit_cid = Some(e.3);
                                        break;
                                    }
                                }
                            }
                            if let Some(cid) = hit_cid {
                                // Fast peek: fuse `$GLOBAL_ARR[const]` (2-op ArrayGetImm inline, or 3-op LoadConst+IndexGet -> 1 direct load, zero container rc traffic!)
                                if sigil == GlobalSigil::Array
                                    && ip < ops_len
                                    && !has_tied_containers
                                    && !has_overloads
                                    && !has_lvalue_substr
                                    && !has_dirty_capture_arr
                                {
                                    match ops[ip] {
                                        Op::ArrayGetImm { dst: out_r, target: it, idx } => {
                                            if it == dst
                                                && (out_r == dst
                                                    || !matches!(ops.get(ip + 1), Some(Op::ArrayGetImm { target: t2, .. }) if *t2 == dst))
                                            {
                                                if let Some(HeapObj::Array(arr)) = heap.get(cid) {
                                                    let rv = arr.get(idx as usize).copied().unwrap_or(Value::UNDEF);
                                                    let is_lv = rv.as_heap().is_some_and(|rid| {
                                                        matches!(heap.get(rid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }))
                                                    });
                                                    if !is_lv {
                                                        if rv.is_heap() {
                                                            heap.retain(rv);
                                                        }
                                                        let slot = &mut regs[out_r as usize];
                                                        let old_out = *slot;
                                                        *slot = rv;
                                                        if old_out.is_heap() {
                                                            heap.release(old_out);
                                                        }
                                                        ip += 1;
                                                        continue;
                                                    }
                                                }
                                            }
                                        }
                                        Op::LoadConst { .. } => {
                                            let adv = try_get_global_arr_const_idx(ops, ip, ops_len, dst, cid, &sub.const_vals, heap, regs);
                                            if adv != 0 {
                                                ip += adv;
                                                continue;
                                            }
                                        }
                                        _ => {}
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
                                if cmp == 1 && (!fa.is_finite() || !fb.is_finite()) {
                                    break Some(cur_op);
                                }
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
                            } else if let (Some(ia), Some(ib)) = (fast_val_as_i48_hot(va, heap), fast_val_as_i48_hot(vb, heap)) {
                                if (va.is_undef() || vb.is_undef())
                                    && (cmp == 4 || cmp == 5)
                                    && ((frames[fidx].warnings_mask & warn_flags::UNINITIALIZED) != 0 || warn_flag_on)
                                {
                                    break Some(cur_op);
                                }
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
                            if has_tied_scalars
                                || has_lvalue_substr
                                || has_dirty_capture_arr
                                || has_dirty_named_hashes
                                || (self.warnings_all_forced
                                    && pkg == SymId::MAIN
                                    && name == SymId::WARNING_FLAG)
                            {
                                break Some(cur_op);
                            }
                            if pkg == SymId::MAIN && name == SymId::UNDERSCORE {
                                if vm_uses_match_vars {
                                    break Some(cur_op);
                                }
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
                            if !has_readonly
                                && ip + 1 < ops_len
                                && matches!(ops[ip], Op::Inc { .. })
                                && try_load_global_inc_store(ops, ip, dst, pkg, name, cid, heap, regs)
                            {
                                ip += 2;
                                continue;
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
                            if has_tied_scalars
                                || !pos_map.is_empty()
                                || self.taint_mode != 0
                                || has_lvalue_substr
                                || (self.warnings_all_forced
                                    && pkg == SymId::MAIN
                                    && name == SymId::WARNING_FLAG)
                            {
                                break Some(cur_op);
                            }
                            let (cid, check_destroy) = if pkg == SymId::MAIN && name == SymId::UNDERSCORE {
                                if Some(underscore_cell) == self.sv_undef_cell
                                    || Some(underscore_cell) == self.sv_yes_cell
                                    || Some(underscore_cell) == self.sv_no_cell
                                    || (!readonly_ids.is_empty()
                                        && readonly_ids.get(&underscore_cell).copied() == Some(heap.slot_gen(underscore_cell)))
                                {
                                    break Some(cur_op);
                                }
                                // Fast fusion for `map { { const_key => $_ } } A..B` loops
                                if ip + 3 < ops_len && matches!(ops[ip + 1], Op::NewHashRef1 { .. }) {
                                    if fast_map_const_key_hashref_loop(
                                        ops,
                                        ip,
                                        src,
                                        &sub.const_str_vals,
                                        regs,
                                        heap,
                                        underscore_cell,
                                        hot_slow_mask,
                                    ) {
                                        ip += 4;
                                        continue;
                                    }
                                }
                                (underscore_cell, false)
                            } else {
                                if name == SymId::WARNING_FLAG {
                                    break Some(cur_op);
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
                                if !readonly_ids.is_empty()
                                    && readonly_ids.get(&cid).copied() == Some(heap.slot_gen(cid))
                                {
                                    break Some(cur_op);
                                }
                                (cid, true)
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
                                if old_inner.is_heap() {
                                    heap.release(old_inner);
                                    if check_destroy && !heap.pending_destroys.is_empty() {
                                        break Some(Op::DrainDestroys);
                                    }
                                }
                            } else {
                                heap.cell_set(cid, v);
                                if check_destroy && !heap.pending_destroys.is_empty() {
                                    break Some(Op::DrainDestroys);
                                }
                            }
                            continue;
                        }
                        Op::Readline { dst, fh_reg: u16::MAX, ctx } if ctx != Context::List && !has_overloads => {
                            if let Some(io_id) = argv_io_opt {
                                let mut rl_ctx = FastReadlineCtx {
                                    hot_cells: [irs_cell, underscore_cell, lineno_cell],
                                    container_ic4,
                                    scalar_ic4,
                                    ascii_str_cache,
                                    pos_map_empty: pos_map.is_empty(),
                                    has_tied_containers,
                                    isa_array_mask,
                                    cached_split_arr,
                                    taint_sym: self.interner.get("^TAINT"),
                                    allow_lit_match: !vm_uses_match_vars
                                        && !has_overloads
                                        && !has_tied_containers
                                        && pos_map.is_empty()
                                        && last_captures.len == 0,
                                    allow_na_batch: !has_tied_scalars
                                        && !has_tied_containers
                                        && !has_overloads
                                        && !has_lvalue_substr
                                        && pos_map.is_empty()
                                        && !has_sig_handlers
                                        && self.taint_mode == 0
                                        && readonly_ids.is_empty(),
                                    sig_hash_id,
                                    env_hash_id,
                                    max_str_bytes,
                                    hot_slow_mask,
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
                            if has_tied_containers || has_overloads {
                                break Some(cur_op);
                            }
                            let arr_v = regs[dst_arr as usize];
                            let str_v = regs[src_str as usize];
                            if fast_split_space_to_array(heap, arr_v, str_v, isa_array_mask, hot_slow_mask) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::Mod { dst, a, b } if !has_overloads => {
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
                                        if matches!(heap.get(id), Some(HeapObj::LvalueSubstr { .. } | HeapObj::ScalarCell(_))) {
                                            break Some(cur_op);
                                        }
                                        if matches!(heap.get(id), Some(HeapObj::LvalueElem { .. })) {
                                            if !has_tied_containers
                                                && !has_tied_scalars
                                                && !has_overloads
                                                && !has_dirty_capture_arr
                                                && !has_dirty_named_hashes
                                            {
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
                        Op::GetUpvalContainer { dst, idx } => {
                            if let Some(&uid) = frames[fidx].upvalues.get(idx as usize) {
                                heap.retain_id(uid);
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = Value::from_heap(uid);
                                if old.is_heap() {
                                    heap.release(old);
                                }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::ShiftArg { dst } => {
                            if !has_perl_arg_lvalue_writer && !has_lvalue_substr && frames[fidx].args_id.is_none() {
                                let v = if *arg_len > 0 {
                                    let val = arg_stack[*arg_base];
                                    if has_arg_lvalue_writer
                                        || has_dirty_capture_arr
                                        || has_dirty_named_hashes
                                    {
                                        if let Some(id) = val.as_heap() {
                                            if matches!(
                                                heap.get(id),
                                                Some(
                                                    HeapObj::ScalarCell(_)
                                                        | HeapObj::LvalueElem { .. }
                                                        | HeapObj::LvalueSubstr { .. }
                                                )
                                            ) {
                                                break Some(cur_op);
                                            }
                                        }
                                    }
                                    if val.is_heap() {
                                        heap.retain(val);
                                    }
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
                            if max_heap_bytes != 0 || has_tied_containers || has_tied_scalars || has_overloads || has_stash_hashes {
                                break Some(cur_op);
                            }
                            let tv = regs[target as usize];
                            if let Some(tid) = tv.as_heap().and_then(|id| heap.resolve_hash_id(id)) {
                                if tid == sig_hash_id || tid == env_hash_id {
                                    break Some(cur_op);
                                }
                                let kv = regs[key as usize];
                                let old_v = if kv.is_small_str() {
                                    match heap.get_mut(tid) {
                                        Some(HeapObj::Hash(m)) => m.try_inc_small_key(kv, delta as i64),
                                        _ => Value::UNDEF,
                                    }
                                } else if let Some(kid) = kv.as_heap() {
                                    heap.hash_inc_by_str_id(tid, kid, delta as i64)
                                } else if let Some(ki) = kv.as_inline_int() {
                                    hash_inc_int_key(heap, tid, ki, delta as i64)
                                } else {
                                    Value::UNDEF
                                };
                                if let Some(old_i) = old_v.as_inline_int() {
                                    if want_val {
                                        let rv = if is_post {
                                            old_v
                                        } else {
                                            Value::from_i48_unchecked(old_i + delta as i64)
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
                            if max_heap_bytes == 0
                                && !has_tied_containers
                                && !has_tied_scalars
                                && !has_overloads
                                && !has_stash_hashes
                                && fast_hash_add_val(heap, regs, sig_hash_id, env_hash_id, target, key, rhs, dst, want_val)
                            {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::HashIncConcatConst { target, str_idx, src, delta, dst, is_post, want_val, is_suffix, .. } => {
                            if max_heap_bytes == 0
                                && !has_tied_containers
                                && !has_tied_scalars
                                && !has_overloads
                                && !has_stash_hashes
                                && fast_hash_inc_concat_const(
                                heap,
                                regs,
                                &sub.const_str_vals,
                                &sub.const_strs,
                                target,
                                str_idx,
                                src,
                                delta,
                                dst,
                                is_post,
                                want_val,
                                is_suffix,
                            ) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::HashIncConcat2 { target, a, sep_idx, b, delta, dst, is_post, want_val, .. } => {
                            if max_heap_bytes != 0 || has_tied_containers || has_tied_scalars || has_overloads || has_stash_hashes {
                                break Some(cur_op);
                            }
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
                                if let Some(old_i) = old_v.as_inline_int() {
                                    if want_val {
                                        let rv = if is_post {
                                            old_v
                                        } else {
                                            Value::from_i48_unchecked(old_i + delta as i64)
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
                        Op::StrEq { dst, a, b } | Op::StrNe { dst, a, b } => {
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
                                let is_ne = matches!(cur_op, Op::StrNe { .. });
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = if eq ^ is_ne { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::AppendStr { dst, src } => {
                            if has_overloads {
                                break Some(cur_op);
                            }
                            if dst != src {
                                let vd = regs[dst as usize];
                                let vs = regs[src as usize];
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
                                if fast_append_str_heap(heap, regs, ascii_str_cache, dst, vd, vs) {
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::SplitLitToArray { dst_arr, src_str, sep_idx } => {
                            if has_tied_containers || has_overloads {
                                break Some(cur_op);
                            }
                            let arr_v = regs[dst_arr as usize];
                            let str_v = regs[src_str as usize];
                            let sep = sub.const_strs[sep_idx as usize].as_bytes();
                            if fast_split_lit_to_array(heap, ascii_str_cache, arr_v, str_v, sep, isa_array_mask, hot_slow_mask) {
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
                                let exists_opt = if kv.is_small_str() {
                                    match heap.get(tid) {
                                        Some(HeapObj::Hash(m)) => Some(m.get_by_val(kv, "").is_some()),
                                        _ => None,
                                    }
                                } else if let Some(i) = kv.as_inline_int() {
                                    if (0..=999_999).contains(&i) {
                                        let mut ibuf = [0u8; 8];
                                        let n = write_i64_at_ptr(i, ibuf.as_mut_ptr());
                                        let s = utf8_str_or_empty(&ibuf[..n]);
                                        match (heap.get(tid), Value::from_small_str(s)) {
                                            (Some(HeapObj::Hash(m)), Some(skv)) => {
                                                Some(m.get_by_val(skv, "").is_some())
                                            }
                                            _ => None,
                                        }
                                    } else {
                                        hash_exists_non_small_key(heap, tid, kv)
                                    }
                                } else {
                                    hash_exists_non_small_key(heap, tid, kv)
                                };
                                if let Some(exists) = exists_opt {
                                    let nv = if exists {
                                        Value::ONE
                                    } else {
                                        SMALL_EMPTY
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
                            if ctx != Context::List
                                && !has_overloads
                                && !has_malformed_utf8
                                && !has_named_captures
                                && !self.named_hashes_populated
                                && self.capture_arr_id == GcId(u32::MAX)
                                && (max_heap_bytes == 0
                                    || (frames.len() <= 1
                                        && self.undo_match_rc_counts.is_empty()
                                        && self.rare_state.is_none()))
                                && (local_marks.len() <= match_saved_depth || last_captures.len == 0) =>
                        {
                            if vm_uses_match_vars {
                                let prev_cap_bytes = if max_heap_bytes != 0 {
                                    last_captures.estimated_bytes()
                                } else {
                                    0
                                };
                                let prev_op = if ip >= 2 { Some(ops[ip - 2]) } else { None };
                                if let Some(res) = try_fast_match_regex_with_vars(
                                    sub,
                                    rx_idx,
                                    target,
                                    negated,
                                    prev_op,
                                    frames,
                                    fidx,
                                    local_marks.len(),
                                    match_saved_depth,
                                    regs,
                                    scalar_ic4,
                                    heap,
                                    pos_map,
                                    last_match_pos,
                                    last_captures,
                                    ascii_str_cache,
                                    &mut self.pending_match_vars,
                                    &mut self.last_successful_regex,
                                    &mut self.last_dyn_match_site,
                                    self.last_paren_cell,
                                    self.caret_n_cell,
                                    self.capture_arr_id,
                                    bytes_capture_locs,
                                    has_readonly,
                                ) {
                                    if max_heap_bytes != 0 {
                                        let new_cap_bytes = last_captures.estimated_bytes();
                                        extra_vm_bytes = extra_vm_bytes
                                            .saturating_sub(prev_cap_bytes)
                                            .saturating_add(new_cap_bytes);
                                        if heap
                                            .estimated_heap_bytes()
                                            .saturating_add(extra_vm_bytes)
                                            > max_heap_bytes
                                        {
                                            if res.is_heap() {
                                                heap.release(res);
                                            }
                                            return Err(
                                                "Out of memory: heap byte limit exceeded\n"
                                                    .to_owned(),
                                            );
                                        }
                                    }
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
                            if let Some(Some(rx)) = sub.regexes.get(rx_idx as usize) {
                                let scope_safe = (local_marks.len() <= match_saved_depth
                                    || (last_captures.len == 0
                                        && !rx.flags.global
                                        && !rx.flags.preserve_match))
                                    && !rx.capture_names.iter().any(|n| n.is_some());
                                if scope_safe && !rx.flags.match_once && !rx.pattern.is_empty() && !rx.has_code_eval() {
                                    if !rx.flags.global && !rx.flags.keep_pos && !rx.flags.match_once && !rx.flags.preserve_match {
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
                                                if hit && last_captures.len > 0 {
                                                    let prev_cap_bytes = if max_heap_bytes != 0 {
                                                        last_captures.estimated_bytes()
                                                    } else {
                                                        0
                                                    };
                                                    last_captures.clear();
                                                    if max_heap_bytes != 0 {
                                                        extra_vm_bytes = extra_vm_bytes
                                                            .saturating_sub(prev_cap_bytes)
                                                            .saturating_add(last_captures.estimated_bytes());
                                                    }
                                                }
                                                let slot = &mut regs[dst as usize];
                                                let old = *slot;
                                                *slot = if hit ^ negated { Value::ONE } else { Value::FALSE };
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
                                            if let Some(hit) = fast_match_signed_int_regex(
                                                regs[target as usize],
                                                heap,
                                                *allow_minus,
                                                *allow_trailing_nl,
                                                rx.flags.is_ascii_aa(),
                                            ) {
                                                if hit && last_captures.len > 0 {
                                                    let prev_cap_bytes = if max_heap_bytes != 0 {
                                                        last_captures.estimated_bytes()
                                                    } else {
                                                        0
                                                    };
                                                    last_captures.clear();
                                                    if max_heap_bytes != 0 {
                                                        extra_vm_bytes = extra_vm_bytes
                                                            .saturating_sub(prev_cap_bytes)
                                                            .saturating_add(last_captures.estimated_bytes());
                                                    }
                                                }
                                                let slot = &mut regs[dst as usize];
                                                let old = *slot;
                                                *slot = if hit ^ negated { Value::ONE } else { Value::FALSE };
                                                if old.is_heap() {
                                                    heap.release(old);
                                                }
                                                continue;
                                            }
                                        }
                                    }
                                    let prev_cap_bytes = if max_heap_bytes != 0 {
                                        last_captures.estimated_bytes()
                                    } else {
                                        0
                                    };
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
                                        vm_ext_state,
                                    ) {
                                        if let Some(err) = pos_map.regex_oom_error.take() {
                                            return Err(err);
                                        }
                                        if pos_map.regex_steps_added != 0 {
                                            local_steps =
                                                local_steps.saturating_add(pos_map.regex_steps_added);
                                            pos_map.regex_steps_added = 0;
                                        }
                                        if max_heap_bytes != 0 {
                                            let new_cap_bytes = last_captures.estimated_bytes();
                                            extra_vm_bytes = extra_vm_bytes
                                                .saturating_sub(prev_cap_bytes)
                                                .saturating_add(new_cap_bytes);
                                            if heap
                                                .estimated_heap_bytes()
                                                .saturating_add(extra_vm_bytes)
                                                > max_heap_bytes
                                            {
                                                if res.is_heap() {
                                                    heap.release(res);
                                                }
                                                return Err(
                                                    "Out of memory: heap byte limit exceeded\n"
                                                        .to_owned(),
                                                );
                                            }
                                        }
                                        let slot = &mut regs[dst as usize];
                                        let old = *slot;
                                        *slot = res;
                                        if old.is_heap() {
                                            heap.release(old);
                                        }
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::MatchRegexDyn { dst, target, pat_reg, flags_str, negated, ctx }
                            if ctx != Context::List
                                && !has_overloads
                                && !has_malformed_utf8
                                && !has_named_captures
                                && !self.named_hashes_populated
                                && self.capture_arr_id == GcId(u32::MAX)
                                && (max_heap_bytes == 0
                                    || (frames.len() <= 1
                                        && self.undo_match_rc_counts.is_empty()
                                        && self.rare_state.is_none()))
                                && (local_marks.len() <= match_saved_depth || last_captures.len == 0) =>
                        {
                            if vm_uses_match_vars {
                                if let Some(res) = try_fast_match_regex_dyn_with_vars(
                                    sub,
                                    flags_str,
                                    pat_reg,
                                    target,
                                    negated,
                                    frames[fidx].func_id as usize,
                                    ip - 1,
                                    regs,
                                    heap,
                                    ascii_str_cache,
                                    self.last_dyn_match_site,
                                    vm_ext_state,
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
                            let prev_cap_bytes = if max_heap_bytes != 0 {
                                last_captures.estimated_bytes()
                            } else {
                                0
                            };
                            let scope_saved = local_marks.len() <= match_saved_depth;
                            let prev_op = if ip >= 2 { Some(ops[ip - 2]) } else { None };
                            if let Some(res) = fast_match_regex_dyn_op(
                                sub,
                                flags_str,
                                pat_reg,
                                target,
                                negated,
                                scope_saved,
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
                                vm_ext_state,
                            ) {
                                if let Some(err) = pos_map.regex_oom_error.take() {
                                    return Err(err);
                                }
                                if pos_map.regex_steps_added != 0 {
                                    local_steps =
                                        local_steps.saturating_add(pos_map.regex_steps_added);
                                    pos_map.regex_steps_added = 0;
                                }
                                if max_heap_bytes != 0 {
                                    let new_cap_bytes = last_captures.estimated_bytes();
                                    extra_vm_bytes = extra_vm_bytes
                                        .saturating_sub(prev_cap_bytes)
                                        .saturating_add(new_cap_bytes);
                                    if heap
                                        .estimated_heap_bytes()
                                        .saturating_add(extra_vm_bytes)
                                        > max_heap_bytes
                                    {
                                        if res.is_heap() {
                                            heap.release(res);
                                        }
                                        return Err(
                                            "Out of memory: heap byte limit exceeded\n".to_owned(),
                                        );
                                    }
                                }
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
                        Op::MakeQr { dst, rx_idx } if max_heap_bytes == 0 && !heap.has_any_destroy && sub.re_code_subs.is_none() => {
                            if let Some(Some(rx)) = sub.regexes.get(rx_idx as usize) {
                                if rx.pattern.is_ascii() {
                                    let id = heap.alloc(HeapObj::Regex(Rc::clone(rx)));
                                    let rv = heap.alloc_ref(id);
                                    heap.release_id(id);
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = rv;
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
                            let no_qr_interp = self
                                .qr_interp_closures
                                .as_ref()
                                .is_none_or(|m| m.is_empty());
                            // Zero-copy in-place append: `$s .= $rhs` / `$s = $s . $rhs` when `dst == a` and `rc == 1`!
                            // Unblessed `HeapObj::Str` + ASCII `TAG_SSTR` cannot be overloaded, undef, or regex-interp.
                            if no_qr_interp && dst == a && a != b && va.is_heap() && self.taint_mode == 0 {
                                if let Some((bb, bl)) = vb.as_small_str() {
                                    if let Some(aid) = va.as_heap() {
                                        if heap.rc_of(aid) == 1 && bb[..bl].is_ascii() {
                                            let prev_st = heap.slot(aid).and_then(|sl| {
                                                if sl.header.blessed().is_none() {
                                                    Some(sl.header.ascii_state())
                                                } else {
                                                    None
                                                }
                                            });
                                            if let Some(prev_st) = prev_st {
                                                if let Some(slot) = heap.slot_mut(aid) {
                                                    if let HeapObj::Str(ref mut s) = slot.obj {
                                                        if s.len().saturating_add(bl) > max_str_bytes {
                                                            break Some(cur_op);
                                                        }
                                                        *ascii_str_cache = None;
                                                        let old_cap = s.capacity();
                                                        let was_empty = s.is_empty();
                                                        s.push_str(utf8_str_or_empty(&bb[..bl]));
                                                        let new_cap = s.capacity();
                                                        let next_st = if prev_st == 1 || was_empty {
                                                            1
                                                        } else if prev_st == 4 {
                                                            3
                                                        } else {
                                                            prev_st
                                                        };
                                                        if next_st != 0 {
                                                            slot.header.set_ascii_state(next_st);
                                                        }
                                                        if new_cap != old_cap {
                                                            heap.update_str_bytes(old_cap, new_cap);
                                                        }
                                                        continue;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                } else if !has_overloads
                                    && fast_concat_inplace_same_dst_heap(
                                        heap,
                                        ascii_str_cache,
                                        va,
                                        vb,
                                        max_str_bytes,
                                    )
                                {
                                    continue;
                                }
                            }
                            if no_qr_interp && dst != a && a != b && va.is_heap() && self.taint_mode == 0 {
                                if !has_tied_scalars
                                    && fast_concat_inplace_store_cell(
                                        heap,
                                        regs,
                                        ops,
                                        &mut ip,
                                        pos_map,
                                        ascii_str_cache,
                                        readonly_ids,
                                        self.sv_undef_cell,
                                        self.sv_yes_cell,
                                        self.sv_no_cell,
                                        dst,
                                        a,
                                        va,
                                        vb,
                                        None,
                                        max_str_bytes,
                                    )
                                {
                                    continue;
                                }
                                if fast_concat_inplace_move(
                                    heap,
                                    regs,
                                    ops,
                                    &mut ip,
                                    frames[fidx].base_reg,
                                    pos_map,
                                    ascii_str_cache,
                                    readonly_ids,
                                    dst,
                                    a,
                                    va,
                                    vb,
                                    None,
                                    max_str_bytes,
                                ) {
                                    continue;
                                }
                            }
                            if has_overloads {
                                break Some(cur_op);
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
                            if max_str_bytes >= 64
                                && fast_concat_stack_buf(heap, regs, ascii_str_cache, dst, a, b, va, vb)
                            {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::ConcatConst { dst, str_idx, src, is_suffix } => {
                            let vb = regs[src as usize];
                            let no_qr_interp = self
                                .qr_interp_closures
                                .as_ref()
                                .is_none_or(|m| m.is_empty());
                            if no_qr_interp && is_suffix && dst != src && vb.is_heap() && self.taint_mode == 0 {
                                if !has_tied_scalars
                                    && fast_concat_inplace_store_cell(
                                        heap,
                                        regs,
                                        ops,
                                        &mut ip,
                                        pos_map,
                                        ascii_str_cache,
                                        readonly_ids,
                                        self.sv_undef_cell,
                                        self.sv_yes_cell,
                                        self.sv_no_cell,
                                        dst,
                                        src,
                                        vb,
                                        Value::UNDEF,
                                        Some(sub.const_strs[str_idx as usize].as_bytes()),
                                        max_str_bytes,
                                    )
                                {
                                    continue;
                                }
                                if fast_concat_inplace_move(
                                    heap,
                                    regs,
                                    ops,
                                    &mut ip,
                                    frames[fidx].base_reg,
                                    pos_map,
                                    ascii_str_cache,
                                    readonly_ids,
                                    dst,
                                    src,
                                    vb,
                                    Value::UNDEF,
                                    Some(sub.const_strs[str_idx as usize].as_bytes()),
                                    max_str_bytes,
                                ) {
                                    continue;
                                }
                            }
                            if has_overloads {
                                break Some(cur_op);
                            }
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
                                if sub.const_strs[str_idx as usize].len().saturating_add(24) > max_str_bytes {
                                    break Some(cur_op);
                                }
                                fast_concat_const_i64(
                                    heap,
                                    regs,
                                    ascii_str_cache,
                                    dst,
                                    src,
                                    sub.const_strs[str_idx as usize].as_bytes(),
                                    ib,
                                    is_suffix,
                                );
                                continue;
                            }
                            if vb.is_undef()
                                && ((frames[fidx].warnings_mask & warn_flags::UNINITIALIZED) != 0 || warn_flag_on)
                            {
                                break Some(cur_op);
                            }
                            if let Some(nv) = fast_concat_const_str(
                                heap,
                                sub.const_strs[str_idx as usize].as_bytes(),
                                vb,
                                is_suffix,
                                max_str_bytes,
                            ) {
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
                        Op::Repeat { dst, a, b, .. } if !has_overloads => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if let Some(nv) = fast_repeat_str(heap, va, vb, max_str_bytes) {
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
                        Op::AppendConcatRange { dst, start, count } if !has_overloads => {
                            let check_uninit = (frames[fidx].warnings_mask & warn_flags::UNINITIALIZED) != 0 || warn_flag_on;
                            if fast_append_concat_range(heap, regs, ascii_str_cache, dst, start, count, check_uninit, max_str_bytes) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::ConcatRange { dst, start, count, is_bytes: false } if !has_overloads => {
                            let check_uninit = (frames[fidx].warnings_mask & warn_flags::UNINITIALIZED) != 0 || warn_flag_on;
                            if fast_concat_range(heap, regs, ascii_str_cache, dst, start, count, check_uninit, max_str_bytes) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if (id == BuiltinId::Ref as u16
                                || id == BuiltinId::Push as u16
                                || id == BuiltinId::Pop as u16
                                || id == BuiltinId::Join as u16
                                || id == BuiltinId::Vec as u16
                                || id == BuiltinId::Index as u16
                                || id == BuiltinId::Lc as u16
                                || id == BuiltinId::Sqrt as u16
                                || id == BuiltinId::Exp as u16
                                || id == BuiltinId::Log as u16
                                || id == BuiltinId::Cos as u16
                                || id == BuiltinId::Sin as u16
                                || id == BuiltinId::Abs as u16
                                || id == BuiltinId::Int as u16
                                || id == BuiltinId::Ord as u16)
                                && !list_buf.is_empty() =>
                        {
                            let can_fast = (hot_slow_mask & HOT_SLOW_COMMON_BUILTIN) == 0;
                            let allow_list = id == BuiltinId::Ref as u16
                                || id == BuiltinId::Push as u16
                                || id == BuiltinId::Pop as u16
                                || id == BuiltinId::Join as u16;
                            if ctx != Context::List || allow_list {
                                let warn_uninit = (frames[fidx].warnings_mask & warn_flags::UNINITIALIZED) != 0 || warn_flag_on;
                                if let Some(rv) = fast_common_builtin(heap, list_buf, id, can_fast, warn_uninit, readonly_ids, max_str_bytes, max_arr_len, max_heap_bytes) {
                                    if ctx == Context::List {
                                        let eff_ctx = resolve_effective_call_ctx(ops, ip, dst, ctx, frames[fidx].call_ctx);
                                        if eff_ctx == Context::List {
                                            if rv.is_heap() {
                                                heap.retain(rv);
                                            }
                                            list_buf.push(rv);
                                            list_written_out = true;
                                        }
                                    }
                                    let slot = &mut regs[dst as usize];
                                    let old = *slot;
                                    *slot = rv;
                                    if old.is_heap() {
                                        heap.release(old);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx: Context::List }
                            if id == BuiltinId::Split as u16
                                && list_buf.len() == 2
                                && !has_overloads
                                && !has_tied_scalars =>
                        {
                            if let Some(cnt) = try_fast_split_chars_list(heap, list_buf, max_arr_len, max_heap_bytes) {
                                list_written_out = true;
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = Value::from_i48_unchecked(cnt);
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
                                && !has_readonly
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
                            if let (Some(sid), Some(off_i), Some(len_i)) = (
                                list_buf[0].as_heap(),
                                list_buf[1].as_inline_int(),
                                list_buf[2].as_inline_int(),
                            ) {
                                if off_i >= 0 && (0..=6).contains(&len_i) {
                                    if let Some((csid, cgen, clen)) = *ascii_str_cache {
                                        if csid == sid && heap.slot_gen(sid) == cgen && (off_i as usize) <= clen {
                                            let start = (off_i as usize).min(clen);
                                            let end = (start + len_i as usize).min(clen);
                                            if let Some(HeapObj::Str(s)) = heap.get(sid) {
                                                if s.len() == clen {
                                                    let sv = small_str_from_bytes(
                                                        &s.as_bytes()[start..end],
                                                    );
                                                    list_buf.clear();
                                                    heap.release_id(sid);
                                                    let slot = &mut regs[dst as usize];
                                                    let old = *slot;
                                                    *slot = sv;
                                                    if old.is_heap() {
                                                        heap.release(old);
                                                    }
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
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
                            if id == BuiltinId::Length as u16
                                && ctx != Context::List
                                && list_buf.len() == 1
                                && !has_overloads
                                && !has_tied_scalars =>
                        {
                            let a0 = list_buf[0];
                            let len_opt = if let Some((b, l)) = a0.as_small_str() {
                                let s = utf8_str_or_empty(&b[..l]);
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
                            if id == BuiltinId::Substr as u16
                                && ctx != Context::List
                                && (list_buf.len() == 2 || list_buf.len() == 3)
                                && !has_overloads
                                && !has_tied_scalars =>
                        {
                            if let Some(nv) = fast_substr_2_or_3(heap, list_buf) {
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = nv;
                                if old.is_heap() { heap.release(old); }
                                continue;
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
                            if let Some(nv) = fast_syswrite_builtin(heap, list_buf, |fd, data| {
                                sysops.write_fd(fd, data)
                            }) {
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = nv;
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::SaveLocalGlobal { sigil: GlobalSigil::Scalar, pkg, name }
                            if pkg == SymId::MAIN && name == SymId::UNDERSCORE && !has_tied_scalars && !has_lvalue_substr && pos_map.is_empty() =>
                        {
                            if Some(underscore_cell) == self.sv_undef_cell
                                || Some(underscore_cell) == self.sv_yes_cell
                                || Some(underscore_cell) == self.sv_no_cell
                                || (!readonly_ids.is_empty()
                                    && readonly_ids.get(&underscore_cell).copied() == Some(heap.slot_gen(underscore_cell)))
                            {
                                break Some(cur_op);
                            }
                            let old = heap.cell_get(underscore_cell);
                            if old.is_heap() {
                                heap.retain(old);
                            }
                            local_undo.push(LocalUndo::GlobalScalar { pkg, name, old, old_pos: None });
                            continue;
                        }
                        Op::PushLocalMark => {
                            local_marks.push(local_undo.len());
                            continue;
                        }
                        Op::PopLocalMark if !has_tied_scalars && !has_readonly => {
                            if let Some(&mark) = local_marks.last() {
                                if match_saved_depth < local_marks.len() {
                                    if local_undo.len() == mark {
                                        local_marks.pop();
                                        continue;
                                    }
                                    if undo_is_underscore_only(local_undo, mark) {
                                        local_marks.pop();
                                        restore_underscore_undo(heap, local_undo, mark, underscore_cell);
                                        continue;
                                    }
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::LoadArgsArray { dst } => {
                            let has_lvalue_arg = has_arg_lvalue_writer
                                && arg_stack[*arg_base..*arg_base + *arg_len].iter().any(|v| {
                                    v.as_heap().is_some_and(|id| {
                                        matches!(
                                            heap.get(id),
                                            Some(
                                                HeapObj::ScalarCell(_)
                                                    | HeapObj::LvalueElem { .. }
                                                    | HeapObj::LvalueSubstr { .. }
                                            )
                                        )
                                    })
                                });
                            if frames[fidx].args_id.is_none()
                                && !has_tied_containers
                                && !has_overloads
                                && !has_perl_arg_lvalue_writer
                                && !has_lvalue_substr
                                && !has_lvalue_arg
                                && !has_dirty_capture_arr
                                && !has_dirty_named_hashes
                            {
                                if list_buf.is_empty()
                                    && fast_load_args_to_array(
                                        ops, ip, ops_len, dst, regs, arg_stack, *arg_base, *arg_len,
                                        isa_array_mask, readonly_ids, heap,
                                    )
                                {
                                    ip += 2;
                                    continue;
                                }
                                if !has_tied_scalars
                                    && !has_stash_hashes
                                    && fast_load_arg_elem_to_list(
                                        ops, ip, ops_len, dst, sub, regs, arg_stack, *arg_base,
                                        *arg_len, list_buf, heap,
                                    )
                                {
                                    ip += 2;
                                    continue;
                                }
                            }
                            materialize_args_array(heap, &mut frames[fidx], regs, dst, arg_stack, *arg_base, *arg_len);
                            continue;
                        }
                        Op::ArrayLastIdx { dst, arr }
                            if !has_overloads
                                && !has_tied_containers
                                && !has_dirty_capture_arr
                                && !frames[fidx].expect_lvalue =>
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
                        Op::BuildRangeList { lhs, rhs } if self.taint_mode == 0 => {
                            if fast_build_range_list(regs, list_buf, lhs, rhs, hot_slow_mask) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::SliceToList { target, is_hash: false }
                            if !has_overloads
                                && !has_tied_containers
                                && !has_dirty_capture_arr
                                && !has_arg_lvalue_writer =>
                        {
                            if fast_slice_to_list(heap, regs, list_buf, target) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx }
                            if id == BuiltinId::Chomp as u16
                                && ctx != Context::List
                                && list_buf.len() <= 1
                                && pos_map.is_empty()
                                && !has_tied_scalars
                                && !has_readonly
                                && !has_utf8_flagged
                                && !has_stash_hashes
                                && !has_readonly_array_elems
                                && !has_overloads =>
                        {
                            if fast_chomp_builtin(heap, regs, list_buf, dst, irs_cell, nl_val, underscore_cell, ascii_str_cache) {
                                continue;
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
                        Op::NewHash { dst } => {
                            let id = heap.alloc_hash_box();
                            let slot = &mut regs[dst as usize];
                            let old = *slot;
                            *slot = Value::from_heap(id);
                            if old.is_heap() { heap.release(old); }
                            continue;
                        }
                        Op::ArrayLen { dst, arr } => {
                            if has_tied_containers
                                || has_overloads
                                || has_stash_hashes
                                || has_dirty_capture_arr
                            {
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
                            if !has_tied_containers
                                && !has_tied_scalars
                                && !has_overloads
                                && !has_dirty_capture_arr
                                && fast_array_to_list(heap, regs, list_buf, ops, ip, arr, has_arg_lvalue_writer)
                            {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::ListBufTailToArray { dst, from } => {
                            if !has_tied_containers
                                && !has_overloads
                                && !has_lvalue_substr
                                && !has_deleted_array_slots
                                && fast_list_buf_tail_to_array(heap, regs, list_buf, isa_array_mask, dst, from, hot_slow_mask)
                            {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::AssignListToArray { dst } => {
                            if !has_tied_containers
                                && !has_overloads
                                && !has_lvalue_substr
                                && !has_deleted_array_slots
                                && !has_readonly_array_elems
                                && readonly_ids.is_empty()
                                && self.each_iters.is_empty()
                            {
                                list_written_out = false;
                                if fast_assign_list_to_array(heap, regs, list_buf, isa_array_mask, dst, hot_slow_mask) {
                                    if !heap.pending_destroys.is_empty() {
                                        break Some(Op::ClearList);
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::PushLvalueElem { target, key, is_hash, for_sub_call } => {
                            if key != Reg::MAX && (has_dirty_capture_arr || has_dirty_named_hashes) {
                                break Some(cur_op);
                            }
                            if !for_sub_call && matches!(ops.get(ip), Some(Op::PopListRaw { .. })) {
                                break Some(cur_op);
                            }
                            if for_sub_call
                                && !has_arg_lvalue_writer
                                && !has_tied_containers
                                && !has_tied_scalars
                                && !has_overloads
                                && !has_stash_hashes
                                && pos_map.is_empty()
                                && fast_push_elem_by_val(regs, target, key, is_hash, list_buf, heap)
                            {
                                continue;
                            }
                            if fast_push_lvalue_elem(regs, target, key, is_hash, list_buf, heap) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::ArrayExtendList { arr } => {
                            if max_heap_bytes == 0
                                && max_arr_len == usize::MAX
                                && !has_tied_containers
                                && !has_overloads
                                && !has_readonly_array_elems
                                && fast_array_extend_list(regs, arr, list_buf, heap, isa_array_mask, readonly_ids)
                            {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::ArrayPush { arr, val } => {
                            if max_heap_bytes != 0 || max_arr_len != usize::MAX || has_tied_containers || has_overloads {
                                break Some(cur_op);
                            }
                            let av = regs[arr as usize];
                            let vv = regs[val as usize];
                            if let Some(tid) = av.as_ref_target(heap).or_else(|| av.as_heap()) {
                                if (isa_array_mask & (1u64 << (tid.0 & 63))) != 0
                                    || (!readonly_ids.is_empty()
                                        && readonly_ids.get(&tid).copied() == Some(heap.slot_gen(tid)))
                                {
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
                            if has_tied_containers
                                || has_overloads
                                || has_deleted_array_slots
                                || has_lvalue_substr
                                || has_dirty_capture_arr
                                || has_readonly_array_elems
                                || !readonly_ids.is_empty()
                            {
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
                        Op::NumEq { dst, a, b }
                        | Op::NumNe { dst, a, b }
                        | Op::NumLt { dst, a, b }
                        | Op::NumLe { dst, a, b }
                        | Op::NumGt { dst, a, b }
                        | Op::NumGe { dst, a, b } => {
                            let va = regs[a as usize];
                            let vb = regs[b as usize];
                            if has_overloads && (va.as_heap().is_some() || vb.as_heap().is_some()) {
                                break Some(cur_op);
                            }
                            let cmp_kind: u8 = match cur_op {
                                Op::NumEq { .. } => 0,
                                Op::NumNe { .. } => 1,
                                Op::NumLt { .. } => 2,
                                Op::NumLe { .. } => 3,
                                Op::NumGt { .. } => 4,
                                _ => 5,
                            };
                            let res_opt = if let (Some(ia), Some(ib)) = (va.as_inline_int(), vb.as_inline_int()) {
                                Some(match cmp_kind {
                                    0 => ia == ib,
                                    1 => ia != ib,
                                    2 => ia < ib,
                                    3 => ia <= ib,
                                    4 => ia > ib,
                                    _ => ia >= ib,
                                })
                            } else if let (Some(fa), Some(fb)) = (fast_as_f64(va), fast_as_f64(vb)) {
                                Some(match cmp_kind {
                                    0 => fa == fb,
                                    1 => fa != fb,
                                    2 => fa < fb,
                                    3 => fa <= fb,
                                    4 => fa > fb,
                                    _ => fa >= fb,
                                })
                            } else if let Some((ia, ib)) = fast_val_as_i48_hot(va, heap).zip(fast_val_as_i48_hot(vb, heap)) {
                                if cmp_kind <= 1
                                    && (va.is_undef() || vb.is_undef())
                                    && ((frames[fidx].warnings_mask & warn_flags::UNINITIALIZED) != 0 || warn_flag_on)
                                {
                                    break Some(cur_op);
                                }
                                Some(match cmp_kind {
                                    0 => ia == ib,
                                    1 => ia != ib,
                                    2 => ia < ib,
                                    3 => ia <= ib,
                                    4 => ia > ib,
                                    _ => ia >= ib,
                                })
                            } else {
                                None
                            };
                            if let Some(res) = res_opt {
                                let slot = &mut regs[dst as usize];
                                let old = *slot;
                                *slot = if res { Value::ONE } else { Value::FALSE };
                                if old.is_heap() { heap.release(old); }
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::SetPackage { pkg } => {
                            frames[fidx].package = pkg;
                            self.current_pkg = pkg;
                            continue;
                        }
                        Op::SetWarnings { mask } => {
                            frames[fidx].warnings_mask = mask;
                            continue;
                        }
                        Op::BlessConst { dst, obj, pkg } => {
                            if (hot_slow_mask & HOT_SLOW_BLESS) == 0
                                && fast_bless_const(heap, regs, dst, obj, pkg, readonly_ids)
                            {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        Op::SubstRegex { dst, target_out, target, rx_idx, repl_reg, negated, non_destructive }
                            if !vm_uses_match_vars
                                && pos_map.is_empty()
                                && !has_overloads
                                && !has_named_captures
                                && !self.named_hashes_populated
                                && self.capture_arr_id == GcId(u32::MAX)
                                && (max_heap_bytes == 0
                                    || (frames.len() <= 1
                                        && self.undo_match_rc_counts.is_empty()
                                        && self.rare_state.is_none())) =>
                        {
                            if let Some(Some(rx)) = sub.regexes.get(rx_idx as usize) {
                                if rx.capture_names.iter().any(|n| n.is_some()) {
                                    break Some(cur_op);
                                }
                                let prev_cap_bytes = if max_heap_bytes != 0 {
                                    last_captures.estimated_bytes()
                                } else {
                                    0
                                };
                                let handled = fast_subst_regex_op(
                                    rx,
                                    regs,
                                    heap,
                                    pos_map,
                                    last_captures,
                                    dst,
                                    target_out,
                                    target,
                                    repl_reg,
                                    negated,
                                    non_destructive,
                                    max_str_bytes,
                                );
                                if let Some(err) = pos_map.regex_oom_error.take() {
                                    return Err(err);
                                }
                                if pos_map.regex_steps_added != 0 {
                                    local_steps =
                                        local_steps.saturating_add(pos_map.regex_steps_added);
                                    pos_map.regex_steps_added = 0;
                                }
                                if handled {
                                    if max_heap_bytes != 0 {
                                        let new_cap_bytes = last_captures.estimated_bytes();
                                        extra_vm_bytes = extra_vm_bytes
                                            .saturating_sub(prev_cap_bytes)
                                            .saturating_add(new_cap_bytes);
                                        if heap
                                            .estimated_heap_bytes()
                                            .saturating_add(extra_vm_bytes)
                                            > max_heap_bytes
                                        {
                                            return Err(
                                                "Out of memory: heap byte limit exceeded\n"
                                                    .to_owned(),
                                            );
                                        }
                                    }
                                    continue;
                                }
                            }
                            break Some(cur_op);
                        }
                        Op::NewCell { dst, init } => {
                            if has_lvalue_substr {
                                break Some(cur_op);
                            }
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
                            if has_tied_scalars || !pos_map.is_empty() || self.taint_mode != 0 {
                                break Some(cur_op);
                            }
                            if let Some(cid) = regs[cell as usize].as_heap() {
                                if Some(cid) == self.sv_undef_cell
                                    || Some(cid) == self.sv_yes_cell
                                    || Some(cid) == self.sv_no_cell
                                    || (!readonly_ids.is_empty()
                                        && readonly_ids.get(&cid).copied() == Some(heap.slot_gen(cid)))
                                    || !matches!(heap.get(cid), Some(HeapObj::ScalarCell(_)))
                                {
                                    break Some(cur_op);
                                }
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
                            if has_tied_scalars || has_readonly || !pos_map.is_empty() {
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
                        Op::CallValue { dst, ctx, .. } | Op::CallNamed { dst, ctx, .. }
                            if !has_sig_handlers
                                && !next_call_lvalue
                                && !db_sub_active
                                && frames.len() < MAX_CALL_DEPTH =>
                        {
                            let hit_opt = match cur_op {
                                Op::CallValue { callee, .. } => {
                                    if has_overloads {
                                        None
                                    } else {
                                        regs[callee as usize].as_heap().map(|cid| (cid, Some(cid)))
                                    }
                                }
                                Op::CallNamed { name, pkg, .. } => {
                                    if !has_deleted_bindings && sub_ic16_epoch == isa_epoch {
                                        let slot_idx = ((pkg.0.wrapping_mul(31) ^ name.0) & 31) as usize;
                                        let (cp, cm, hit_cid) = sub_ic16[slot_idx];
                                        if cp == pkg && cm == name && hit_cid != GcId(0) {
                                            Some((hit_cid, None))
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                }
                                _ => None,
                            };
                            if let Some((cid, callee_id)) = hit_opt {
                                if let Some(HeapObj::Closure { func_id: fid_c, upvalues, .. }) = heap.get(cid) {
                                    let fid_c = *fid_c;
                                    if (fid_c & 0x8000_0000) == 0 {
                                        let call_ctx = resolve_effective_call_ctx(ops, ip, dst, ctx, frames[fidx].call_ctx);
                                        let ulen = upvalues.len();
                                        let upvals = if ulen == 0 {
                                            Vec::new()
                                        } else {
                                            let uptr = upvalues.as_ptr();
                                            clone_retain_upvals(heap, upval_vec_pool, uptr, ulen)
                                        };
                                        let caller = &mut frames[fidx];
                                        caller.ip = ip;
                                        caller.arg_base = *arg_base;
                                        caller.arg_len = *arg_len;
                                        let new_arg_base = arg_stack.len();
                                        let new_arg_len = list_buf.len();
                                        if new_arg_len > 0 {
                                            arg_stack.extend_from_slice(list_buf);
                                            list_buf.clear();
                                        }
                                        let new_base = regs_all.len();
                                        let new_sub = &subs[fid_c as usize];
                                        let new_nregs = (new_sub.num_regs as usize).max(1);
                                        regs_all.resize(new_base + new_nregs, Value::UNDEF);
                                        let new_warn = if new_sub.uses_warnings {
                                            new_sub.warnings_mask
                                        } else {
                                            new_sub.warnings_mask & warn_flags::SPECIAL_BITS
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
                                            is_require: false,
                                            saved_warn_bits: None,
                                            method_ctx: None,
                                            callee_id,
                                            prev_list_written: prev_lw,
                                            expect_lvalue: false,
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
                            break Some(cur_op);
                        }
                        Op::Return { src, has_val, from_list: false } if !has_sig_handlers => {
                            let f = &frames[fidx];
                            let undo_ok = local_undo.len() == f.local_undo_mark
                                || (!has_tied_scalars && !has_readonly && undo_is_underscore_only(local_undo, f.local_undo_mark));
                            if !f.return_to_host
                                && undo_ok
                                && heap.pending_destroys.is_empty()
                                && try_stack.last().map(|t| t.frame_depth <= fidx).unwrap_or(true)
                            {
                                let call_ctx = f.call_ctx;
                                let val = if has_val {
                                    let v = regs[src as usize];
                                    if let Some(vid) = v.as_heap() {
                                        if matches!(
                                            heap.get(vid),
                                            Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
                                        ) || has_overloads
                                        {
                                            break Some(cur_op);
                                        }
                                        heap.retain(v);
                                    }
                                    if call_ctx == Context::List && !list_written_out {
                                        return_set_list_buf_val(heap, list_buf, ops, ip.saturating_sub(1), v);
                                    }
                                    v
                                } else {
                                    if call_ctx == Context::List {
                                        return_clear_list_buf(heap, list_buf);
                                    }
                                    Value::UNDEF
                                };
                                let Some(mut popped) = frames.pop() else {
                                    break None;
                                };
                                if local_marks.len() > popped.local_marks_len {
                                    local_marks.truncate(popped.local_marks_len);
                                }
                                if local_undo.len() > popped.local_undo_mark {
                                    restore_underscore_undo(heap, local_undo, popped.local_undo_mark, underscore_cell);
                                }
                                list_written_out = if call_ctx == Context::List {
                                    true
                                } else {
                                    popped.prev_list_written
                                };
                                for &v in &regs_all[popped.base_reg..] {
                                    if v.is_heap() {
                                        heap.release(v);
                                    }
                                }
                                regs_all.truncate(popped.base_reg);
                                for &v in &arg_stack[popped.arg_orig_base..] {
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
                            if fast_make_closure(
                                heap,
                                regs,
                                dst,
                                proto_fid,
                                &subs[proto_fid as usize].upvalues,
                                frames[fidx].package,
                            ) {
                                continue;
                            }
                            break Some(cur_op);
                        }
                        other => break Some(other),
                    }
                }
            };
            let fid = self.frame_at(fidx).func_id as usize;
            let base = self.frames[fidx].base_reg;
            self.frames[fidx].arg_base = arg_base_out;
            self.frames[fidx].arg_len = arg_len_out;
            self.list_written = list_written_out;
            if enforce_limits {
                self.steps_executed = local_steps;
                if let Some(msg) = budget_err {
                    self.frames[fidx].ip = ip;
                    return Err(msg.to_owned());
                }
            }
            let op = match op {
                None => {
                    self.frames[fidx].ip = ip;
                    let popped = self.pop_frame_hot();
                    if popped.return_to_host {
                        return Ok(last_ret);
                    }
                    continue;
                }
                Some(o) => o,
            };
            self.frames[fidx].ip = ip;
            if self.heap.pending_destroys.is_empty() {
                match op {
                    Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx } => {
                        if (id == BuiltinId::Print as u16 || id == BuiltinId::Say as u16)
                            && self.capture_stdout.is_none()
                            && self.selected_fh.is_none()
                            && self.taint_mode == 0
                            && self.unicode_flags == 0
                            && self.overloads.is_empty()
                            && self.tied_scalars.is_empty()
                            && self.tied_handles.is_empty()
                            && !self.has_sig_handlers
                            && !self.list_buf.is_empty()
                            && ctx != Context::List
                            && fast_print_stdout_hot(self, base, dst, id == BuiltinId::Say as u16)
                        {
                            continue;
                        }
                        if id == BuiltinId::Bless as u16
                            && self.heap.max_heap_bytes == 0
                            && self.taint_mode == 0
                            && self.overloads.is_empty()
                            && self.tied_scalars.is_empty()
                            && self.tied_arrays.is_empty()
                            && self.tied_hashes.is_empty()
                            && self.anonymized_stashes.is_empty()
                            && !self.has_sig_handlers
                            && !self.heap.has_any_destroy
                            && (1..=2).contains(&self.list_buf.len())
                            && fast_bless_hot(self, fidx, base, dst, ctx)
                        {
                            continue;
                        }
                        if id == BuiltinId::Keys as u16
                            && ctx != Context::List
                            && self.list_buf.len() == 1
                            && self.taint_mode == 0
                            && self.overloads.is_empty()
                            && self.tied_hashes.is_empty()
                            && self.tied_arrays.is_empty()
                            && self.each_iters.is_empty()
                            && self.stash_hashes.is_empty()
                            && self.os_err_hash_id == GcId(u32::MAX)
                            && self.plus_hash_id == GcId(u32::MAX)
                            && self.minus_hash_id == GcId(u32::MAX)
                            && self.capture_hash_id == GcId(u32::MAX)
                            && self.capture_all_hash_id == GcId(u32::MAX)
                            && !self.caret_capture_dirty
                            && fast_keys_scalar_hot(self, base, dst)
                        {
                            continue;
                        }
                    }
                    Op::CallMethod { dst, invocant, method, super_call: false, ctx } => {
                        if !self.db_sub_active
                            && !self.next_call_lvalue
                            && !self.has_sig_handlers
                            && self.overloads.is_empty()
                            && self.taint_mode == 0
                            && self.anonymized_stashes.is_empty()
                            && self.frames.len() < MAX_CALL_DEPTH
                            && fast_call_method_stash_hot(self, fidx, base, dst, invocant, method, ctx)
                        {
                            continue;
                        }
                    }
                    Op::CallNamed { dst, name, pkg, ctx } => {
                        if !self.db_sub_active
                            && !self.next_call_lvalue
                            && !self.has_sig_handlers
                            && !self.has_deleted_call_bindings()
                            && self.frames.len() < MAX_CALL_DEPTH
                            && pkg != self.utf8_sym
                            && pkg != self.re_sym
                            && fast_call_named_stash_hot(self, fidx, dst, name, pkg, ctx)
                        {
                            continue;
                        }
                    }
                    Op::AssignListToHash { dst } => {
                        if self.heap.max_heap_bytes == 0
                            && self.overloads.is_empty()
                            && self.tied_hashes.is_empty()
                            && self.tied_arrays.is_empty()
                            && self.stash_hashes.is_empty()
                            && self.each_iters.is_empty()
                            && !self.has_lvalue_substr
                            && self.os_err_hash_id == GcId(u32::MAX)
                            && self.plus_hash_id == GcId(u32::MAX)
                            && self.minus_hash_id == GcId(u32::MAX)
                            && self.capture_hash_id == GcId(u32::MAX)
                            && self.capture_all_hash_id == GcId(u32::MAX)
                            && self.readonly_hash_keys.is_empty()
                            && self.restricted_hashes.is_empty()
                            && self.readonly_ids.is_empty()
                            && self.list_buf.len() <= 512
                            && (self.list_buf.len() & 1) == 0
                            && fast_assign_list_to_hash_hot(self, base, dst)
                        {
                            continue;
                        }
                    }
                    Op::PushListFlatten { src, sigil } => {
                        if self.heap.max_heap_bytes == 0
                            && self.budget.max_arr_len == usize::MAX
                            && matches!(sigil, GlobalSigil::Array | GlobalSigil::Hash)
                            && self.overloads.is_empty()
                            && self.tied_hashes.is_empty()
                            && self.tied_arrays.is_empty()
                            && self.stash_hashes.is_empty()
                            && !self.named_hashes_dirty
                            && !self.caret_capture_dirty
                            && self.hash_utf8_keys.as_ref().is_none_or(|m| m.is_empty())
                            && fast_push_list_flatten_hot(self, base, src, sigil)
                        {
                            continue;
                        }
                    }
                    Op::ListLen { dst } => {
                        if !self.heap.has_any_destroy || self.list_buf.is_empty() {
                            fast_list_len_hot(self, base, dst);
                            continue;
                        }
                    }
                    Op::Return { src, has_val, from_list: false } => {
                        if self.frames[fidx].return_to_host
                            && !self.has_sig_handlers
                            && self.taint_mode == 0
                            && self.overloads.is_empty()
                            && self.local_undo.len() == self.frames[fidx].local_undo_mark
                        {
                            if let Some(val) = fast_return_to_host_hot(self, fidx, fid, ip, base, src, has_val) {
                                return Ok(val);
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(res) = exec_outer_slow_dispatch_cold(
                self,
                op,
                fidx,
                fid,
                ip,
                base,
                stop_depth,
                &mut last_ret,
            ) {
                return res;
            }
        }
    }


    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    fn push_frame_from_list_buf_hot(
        &mut self,
        func_id: u32,
        inv_opt: Option<Value>,
        upvalues: Vec<GcId>,
        dst_reg: Option<Reg>,
        ctx: Context,
    ) -> VmResult<()> {
        if self.frames.len() >= MAX_CALL_DEPTH {
            return deep_recursion_err_cold(self, upvalues);
        }
        let base_reg = self.regs.len();
        let num_regs = self.sub_at(func_id as usize).num_regs as usize;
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
            return_to_host: false,
            eval_text: None,
            is_require: false,
            saved_warn_bits: None,
            method_ctx: None,
            callee_id: None,
            prev_list_written: prev_lw,
            expect_lvalue,
        });
        Ok(())
    }


    #[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
    fn pop_frame_hot(&mut self) -> CallFrame {
        let mut f = self.frames.pop().expect("pop_frame_hot called on empty frame stack");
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
        if !f.upvalues.is_empty() {
            for &u in &f.upvalues {
                self.heap.release_id(u);
            }
            let uv = std::mem::take(&mut f.upvalues);
            if uv.capacity() <= 8 && self.upval_vec_pool.len() < 64 {
                let mut uv = uv;
                uv.clear();
                self.upval_vec_pool.push(uv);
            }
        }
        if !self.pos_map.is_empty() {
            self.pos_map.retain_alive(f.base_reg, &self.heap);
        }
        if !self.heap.pending_destroys.is_empty() {
            self.drain_destroys();
        }
        f
    }

}

#[inline(never)]
fn vm_actually_may_write_arg_lvalue_cold(vm: &Vm) -> bool {
    if vm.has_svreadonly {
        return true;
    }
    for entry in &vm.native_entries {
        if let SubEntry::Native(f) = entry {
            if crate::stdlib::native_wants_lvalue(*f) {
                return true;
            }
        }
    }
    for sub in &vm.subs {
        let ops = &sub.ops;
        for (i, op) in ops.iter().enumerate() {
            match *op {
                Op::EvalString { .. } | Op::GotoSub { .. } | Op::LoadLvalueCtx { .. } => {
                    return true;
                }
                Op::LoadArgsArray { dst } => {
                    let safe_copy = i + 2 < ops.len()
                        && matches!(ops[i + 1], Op::ArrayToList { arr } if arr == dst)
                        && matches!(ops[i + 2], Op::AssignListToArray { dst: t } if t != dst)
                        && (i + 3 == ops.len()
                            || matches!(
                                ops[i + 3],
                                Op::NewHash { dst: d }
                                    | Op::NewArray { dst: d }
                                    | Op::LoadConst { dst: d, .. }
                                    | Op::LoadUndef { dst: d }
                                    | Op::LoadStr { dst: d, .. }
                                    | Op::LoadVStr { dst: d, .. }
                                    | Op::ClearReg { reg: d }
                                    if d == dst
                            ));
                    let safe_len = i + 1 < ops.len()
                        && matches!(
                            ops[i + 1],
                            Op::ArrayLen { dst: d2, arr } | Op::ArrayLastIdx { dst: d2, arr }
                                if arr == dst && d2 == dst
                        );
                    let safe_sub_arg = i + 2 < ops.len()
                        && matches!(
                            (ops[i + 1], ops[i + 2]),
                            (
                                Op::LoadConst { dst: k, .. }
                                | Op::LoadStr { dst: k, .. }
                                | Op::Move { dst: k, .. }
                                | Op::LoadArgElem { dst: k, .. },
                                Op::PushLvalueElem { target, key, is_hash: false, for_sub_call: true }
                            ) if target == dst && key == k && k != dst && k != Reg::MAX
                        );
                    if !safe_copy && !safe_len && !safe_sub_arg {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

#[inline(never)]
fn vm_perl_subs_may_write_arg_lvalue_cold(vm: &Vm) -> bool {
    if vm.has_svreadonly {
        return true;
    }
    let allow_safe_sub_arg = !vm.has_arg_lvalue_writer;
    for sub in &vm.subs {
        let ops = &sub.ops;
        for (i, op) in ops.iter().enumerate() {
            match *op {
                Op::EvalString { .. } | Op::GotoSub { .. } | Op::LoadLvalueCtx { .. } => {
                    return true;
                }
                Op::LoadArgsArray { dst } => {
                    let safe_copy = i + 2 < ops.len()
                        && matches!(ops[i + 1], Op::ArrayToList { arr } if arr == dst)
                        && matches!(ops[i + 2], Op::AssignListToArray { dst: t } if t != dst)
                        && (i + 3 == ops.len()
                            || matches!(
                                ops[i + 3],
                                Op::NewHash { dst: d }
                                    | Op::NewArray { dst: d }
                                    | Op::LoadConst { dst: d, .. }
                                    | Op::LoadUndef { dst: d }
                                    | Op::LoadStr { dst: d, .. }
                                    | Op::LoadVStr { dst: d, .. }
                                    | Op::ClearReg { reg: d }
                                    if d == dst
                            ));
                    let safe_len = i + 1 < ops.len()
                        && matches!(
                            ops[i + 1],
                            Op::ArrayLen { dst: d2, arr } | Op::ArrayLastIdx { dst: d2, arr }
                                if arr == dst && d2 == dst
                        );
                    let safe_sub_arg = allow_safe_sub_arg
                        && i + 2 < ops.len()
                        && matches!(
                            (ops[i + 1], ops[i + 2]),
                            (
                                Op::LoadConst { dst: k, .. }
                                | Op::LoadStr { dst: k, .. }
                                | Op::Move { dst: k, .. }
                                | Op::LoadArgElem { dst: k, .. },
                                Op::PushLvalueElem { target, key, is_hash: false, for_sub_call: true }
                            ) if target == dst && key == k && k != dst && k != Reg::MAX
                        );
                    if !safe_copy && !safe_len && !safe_sub_arg {
                        return true;
                    }
                }
                _ => {}
            }
        }
    }
    false
}

#[cold]
#[inline(never)]
fn detect_forward_methods_for_safe_args_cold(vm: &mut Vm) {
    for sub in &mut vm.subs {
        if sub.forward_method.is_some() || sub.leaf_method.is_some() {
            continue;
        }
        let mut active_buf = [Op::Nop; 16];
        let mut active_len = 0usize;
        let mut too_long = false;
        for &op in &sub.ops {
            if matches!(op, Op::Nop | Op::DrainDestroys | Op::ClearReg { .. } | Op::ClearRegs { .. }) {
                continue;
            }
            if active_len >= 16 {
                too_long = true;
                break;
            }
            active_buf[active_len] = op;
            active_len += 1;
        }
        if too_long || active_len < 6 {
            continue;
        }
        let active = &active_buf[..active_len];
        let r0 = match active[0] {
            Op::LoadArgElem { dst, idx: 0 } | Op::ShiftArg { dst } => dst,
            _ => continue,
        };
        let mut pos = 1usize;
        if matches!(active[pos], Op::ClearList) {
            pos += 1;
        }
        if pos + 4 >= active_len {
            continue;
        }
        let pass_arg1 = match (active[pos], active[pos + 1], active[pos + 2]) {
            (
                Op::LoadArgsArray { dst: r_args },
                Op::LoadConst { dst: r_k, idx },
                Op::PushLvalueElem { target, key, is_hash: false, for_sub_call: true },
            ) if target == r_args
                && key == r_k
                && r_k != r_args
                && r_k != Reg::MAX
                && sub.const_vals.get(idx as usize).and_then(|v| v.as_inline_int()) == Some(1) =>
            {
                pos += 3;
                true
            }
            _ => false,
        };
        if !pass_arg1 || pos >= active_len {
            continue;
        }
        if let Op::CallMethod { dst: r1, invocant, method, super_call: false, .. } = active[pos] {
            if invocant == r0 {
                pos += 1;
                let mut ret_reg = r1;
                if pos + 1 < active_len {
                    if let Op::Move { dst: mr, src: ms } = active[pos] {
                        if ms == r1 {
                            ret_reg = mr;
                            pos += 1;
                        }
                    }
                }
                if pos + 1 == active_len {
                    if let Op::Return { src, has_val, from_list } = active[pos] {
                        if !has_val || src == ret_reg || from_list {
                            sub.forward_method = Some((method, true));
                        }
                    }
                }
            }
        }
    }
}

#[cold]
#[inline(never)]
fn deep_recursion_err_cold(vm: &mut Vm, upvalues: Vec<GcId>) -> VmResult<()> {
    for old in vm.list_buf.drain(..) {
        vm.heap.release(old);
    }
    for u in upvalues {
        vm.heap.release_id(u);
    }
    Err("Deep recursion: call stack limit exceeded\n".to_owned())
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn exec_outer_match_regex_dyn_cold(
    vm: &mut Vm,
    fidx: usize,
    fid: usize,
    ip: usize,
    base: usize,
    dst: Reg,
    target: Reg,
    pat_reg: Reg,
    flags_str: u32,
    negated: bool,
) -> bool {
    let sub = &vm.subs[fid];
    let prev_op = if ip >= 2 { Some(sub.ops[ip - 2]) } else { None };
    let regs = &mut vm.regs[base..];
    if let Some(res) = fast_match_regex_dyn_op(
        sub,
        flags_str,
        pat_reg,
        target,
        negated,
        true,
        prev_op,
        regs,
        base,
        &vm.frames[fidx].upvalues,
        &vm.scalar_ic4,
        &mut vm.heap,
        &mut vm.pos_map,
        &mut vm.last_match_pos,
        &mut vm.last_captures,
        &mut vm.ascii_str_cache,
        &mut vm.bytes_capture_locs,
        &mut vm.vm_ext_state,
    ) {
        let slot = &mut regs[dst as usize];
        let old = *slot;
        *slot = res;
        if old.is_heap() {
            vm.heap.release(old);
        }
        return true;
    }
    false
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn exec_outer_call_named_cold(
    vm: &mut Vm,
    fidx: usize,
    ip: usize,
    dst: Reg,
    name: SymId,
    pkg: SymId,
    ctx: Context,
) -> VmResult<bool> {
    if vm.sub_ic16_epoch != vm.isa_epoch {
        vm.sub_ic16 = [(SymId::EMPTY, SymId::EMPTY, GcId(0)); 32];
        vm.sub_ic16_epoch = vm.isa_epoch;
    }
    let slot_idx = ((pkg.0.wrapping_mul(31) ^ name.0) & 31) as usize;
    let (cp, cm, hit_cid) = vm.sub_ic16[slot_idx];
    let cid_opt = if cp == pkg && cm == name && hit_cid != GcId(0) {
        Some(hit_cid)
    } else {
        vm.ensure_builtin_pkg_loaded(pkg);
        let found = vm
            .find_sub_in_pkg(pkg, name)
            .and_then(|cv| cv.as_heap());
        if let Some(cid) = found {
            vm.sub_ic16[slot_idx] = (pkg, name, cid);
        }
        found
    };
    if let Some(cid) = cid_opt {
        let closure_info = match vm.heap.get(cid) {
            Some(HeapObj::Closure { func_id, upvalues, .. }) if (*func_id & 0x8000_0000) == 0 => {
                Some((*func_id, upvalues.as_ptr(), upvalues.len()))
            }
            _ => None,
        };
        if let Some((fid_c, uptr, ulen)) = closure_info {
            let eff_ctx = vm.effective_call_ctx(fidx, ip, dst, ctx);
            let upvals = if ulen == 0 {
                Vec::new()
            } else {
                let slice = unsafe { std::slice::from_raw_parts(uptr, ulen) };
                for &u in slice {
                    vm.heap.retain_id(u);
                }
                vm.take_upval_vec(slice)
            };
            vm.push_frame_from_list_buf_hot(fid_c, None, upvals, Some(dst), eff_ctx)?;
            return Ok(true);
        }
    }
    Ok(false)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn exec_outer_return_cold(
    vm: &mut Vm,
    fidx: usize,
    fid: usize,
    ip: usize,
    base: usize,
    src: Reg,
    has_val: bool,
    from_list: bool,
    last_ret: &mut Value,
) -> bool {
    let f = &vm.frames[fidx];
    if f.return_to_host
        || f.args_id.is_some()
        || vm.local_undo.len() != f.local_undo_mark
        || vm.local_marks.len() != f.local_marks_len
        || !vm.heap.pending_destroys.is_empty()
        || !vm.try_stack.last().map(|t| t.frame_depth <= fidx).unwrap_or(true)
    {
        return false;
    }
    let call_ctx = f.call_ctx;
    let val = if !has_val {
        if call_ctx == Context::List {
            for old in vm.list_buf.drain(..) { vm.heap.release(old); }
            vm.list_written = true;
        }
        Value::UNDEF
    } else if from_list {
        if call_ctx == Context::List {
            vm.list_written = true;
            Value::from_i48_unchecked(vm.list_buf.len() as i64)
        } else {
            let last = vm.list_buf.pop().unwrap_or(Value::UNDEF);
            for v in vm.list_buf.drain(..) { vm.heap.release(v); }
            last
        }
    } else {
        let v = vm.reg_at(base + src as usize);
        if v.is_heap() { vm.heap.retain(v); }
        if call_ctx == Context::List && !vm.list_written {
            if !(!vm.list_buf.is_empty()
                && return_preceded_by_list_emit(&vm.subs[fid].ops, ip.saturating_sub(1)))
            {
                for old in vm.list_buf.drain(..) { vm.heap.release(old); }
                if v.is_heap() { vm.heap.retain(v); }
                vm.list_buf.push(v);
            }
            vm.list_written = true;
        }
        v
    };
    let Some(mut popped) = vm.frames.pop() else {
        return false;
    };
    if call_ctx != Context::List {
        vm.list_written = popped.prev_list_written;
    } else {
        vm.list_written = true;
    }
    for i in popped.base_reg..vm.regs.len() {
        let v = vm.regs[i];
        if v.is_heap() {
            vm.regs[i] = Value::UNDEF;
            vm.heap.release(v);
        }
    }
    vm.regs.truncate(popped.base_reg);
    for i in popped.arg_orig_base..vm.arg_stack.len() {
        let v = vm.arg_stack[i];
        if v.is_heap() {
            vm.heap.release(v);
        }
    }
    vm.arg_stack.truncate(popped.arg_orig_base);
    if !popped.upvalues.is_empty() {
        for &u in &popped.upvalues {
            vm.heap.release_id(u);
        }
        let uv = std::mem::take(&mut popped.upvalues);
        vm.recycle_upval_vec(uv);
    }
    *last_ret = val;
    if let Some(dr) = popped.dst_reg {
        if let Some(caller_base) = vm.frames.last().map(|f| f.base_reg) {
            vm.set_reg_owned(caller_base, dr, val);
        } else if val.is_heap() {
            vm.heap.release(val);
        }
    } else if val.is_heap() {
        vm.heap.release(val);
    }
    true
}

#[inline(never)]
fn exec_outer_err_unwind_cold(vm: &mut Vm, stop_depth: usize, err: String) -> Option<VmResult<Value>> {
    if err.starts_with("\x00EXIT:") || Vm::is_fatal_budget_err(&err) {
        return Some(Err(err));
    }
    if let Some(rest) = err.strip_prefix("\x00LOOPCTL:") {
        if let Some((fi_s, ip_s)) = rest.split_once(':') {
            if let (Ok(target_fi), Ok(target_ip)) = (fi_s.parse::<usize>(), ip_s.parse::<usize>()) {
                if target_fi >= stop_depth {
                    let target_depth = target_fi + 1;
                    while vm.frames.len() > target_depth {
                        vm.pop_frame_hot();
                    }
                    while let Some(tf_ref) = vm.try_stack.last() {
                        if tf_ref.frame_depth > target_depth {
                            vm.try_stack.pop();
                        } else if tf_ref.frame_depth == target_depth
                            && (target_ip < tf_ref.push_ip || target_ip >= tf_ref.catch_ip)
                        {
                            if let Some(tf) = vm.try_stack.pop() {
                                vm.unwind_eval_regs(&tf);
                                vm.local_marks.truncate(tf.local_marks_len);
                                vm.restore_locals_to(tf.local_undo_mark);
                            }
                        } else {
                            break;
                        }
                    }
                    vm.frames[target_fi].ip = target_ip;
                    return None;
                }
            }
        }
        return Some(Err(err));
    }
    if vm.try_stack.last().is_some_and(|tf| tf.frame_depth > stop_depth) {
        if let Some(tf) = vm.try_stack.pop() {
            let err_val = if let Some(obj) = vm.pending_die_obj.take() {
                obj
            } else {
                vm.heap.alloc_str(err)
            };
            vm.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, err_val);
            while vm.frames.len() > tf.frame_depth {
                vm.pop_frame_hot();
            }
            vm.unwind_eval_regs(&tf);
            vm.local_marks.truncate(tf.local_marks_len);
            vm.restore_locals_to(tf.local_undo_mark);
            vm.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, err_val);
            vm.heap.release(err_val);
            if let Some(cur_frame) = vm.frames.last_mut() {
                let cur_base = cur_frame.base_reg;
                cur_frame.ip = tf.catch_ip;
                if tf.dst_reg != Reg::MAX {
                    vm.set_reg_owned(cur_base, tf.dst_reg, Value::UNDEF);
                }
            }
            return None;
        }
    }
    Some(Err(err))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn exec_outer_slow_dispatch_cold(
    vm: &mut Vm,
    op: Op,
    fidx: usize,
    fid: usize,
    ip: usize,
    base: usize,
    stop_depth: usize,
    last_ret: &mut Value,
) -> Option<VmResult<Value>> {
    if !vm.heap.pending_destroys.is_empty() {
        vm.drain_destroys();
    }

    match op {
        Op::MatchRegexDyn { dst, target, pat_reg, flags_str, negated, ctx }
            if ctx != Context::List
                && !vm.uses_match_vars
                && vm.overloads.is_empty()
                && vm.taint_mode == 0
                && vm.heap.max_heap_bytes == 0
                && vm.budget.max_steps == u64::MAX
                && !vm.named_hashes_populated
                && vm.plus_hash_id == GcId(u32::MAX)
                && vm.minus_hash_id == GcId(u32::MAX)
                && vm.capture_hash_id == GcId(u32::MAX)
                && vm.capture_all_hash_id == GcId(u32::MAX)
                && vm.capture_arr_id == GcId(u32::MAX)
                && vm.local_marks.len() <= vm.match_saved_depth =>
        {
            if exec_outer_match_regex_dyn_cold(vm, fidx, fid, ip, base, dst, target, pat_reg, flags_str, negated) {
                return None;
            }
        }
        Op::ArrayToList { arr } if vm.has_arg_lvalue_writer => {
            match try_array_to_list_call_lvalues_cold(vm, fidx, fid, ip, base, arr) {
                Ok(true) => return None,
                Ok(false) => {}
                Err(e) => return Some(Err(e)),
            }
        }
        Op::SliceToList { target, is_hash } if vm.has_arg_lvalue_writer => {
            if try_slice_to_list_call_lvalues_cold(vm, fidx, fid, ip, base, target, is_hash) {
                return None;
            }
        }
        Op::ForeachIter { idx_reg, list_arr, item_dst, end_target }
            if (!vm.deleted_array_slots.is_empty() || vm.has_lvalue_substr) && vm.taint_mode == 0 =>
        {
            if try_foreach_iter_hole_alias_cold(
                vm, fidx, fid, ip, base, idx_reg, list_arr, item_dst, end_target,
            ) {
                return None;
            }
        }
        Op::Jump { target } if (vm.has_lvalue_substr && vm.taint_mode == 0) || !vm.readonly_ids.is_empty() => {
            if try_jump_unwind_locals_cold(vm, fidx, fid, ip, target) {
                return None;
            }
        }
        Op::LoopCtlNonLocal { kind, label } => {
            match vm.exec_loop_ctl_non_local_op(fidx, fid, ip, stop_depth, kind, label) {
                Ok(true) => return None,
                Ok(false) => {}
                Err(e) => return Some(Err(e)),
            }
        }
        Op::CallNamed { dst, name, pkg, ctx }
            if !vm.db_sub_active && !vm.has_deleted_call_bindings() =>
        {
            match exec_outer_call_named_cold(vm, fidx, ip, dst, name, pkg, ctx) {
                Ok(true) => return None,
                Ok(false) => {}
                Err(e) => return Some(Err(e)),
            }
        }
        Op::Return { src, has_val, from_list }
            if vm.taint_mode == 0
                && (!has_val
                    || from_list
                    || !vm.reg_at(base + src as usize).as_heap().is_some_and(|vid| {
                        matches!(
                            vm.heap.get(vid),
                            Some(
                                HeapObj::ScalarCell(_)
                                    | HeapObj::LvalueElem { .. }
                                    | HeapObj::LvalueSubstr { .. }
                            )
                        )
                    })) =>
        {
            if exec_outer_return_cold(vm, fidx, fid, ip, base, src, has_val, from_list, last_ret) {
                return None;
            }
        }
        _ => {}
    }

    let mut host_return = false;
    let step_res = if let Op::CallBuiltin { dst, id, fh_reg: u16::MAX, ctx } = op {
        if (id == BuiltinId::Print as u16
            || id == BuiltinId::Say as u16
            || id == BuiltinId::Bless as u16
            || (id == BuiltinId::Shift as u16
                && !vm.has_lvalue_substr
                && !vm.caret_capture_dirty
                && vm.deleted_array_slots.is_empty()))
            && vm.taint_mode == 0
            && vm.overloads.is_empty()
            && vm.tied_scalars.is_empty()
            && vm.tied_arrays.is_empty()
            && vm.tied_handles.is_empty()
            && vm.anonymized_stashes.is_empty()
            && vm.isa_array_ids.is_empty()
            && !vm.has_sig_handlers
        {
            let eff_ctx = vm.effective_call_ctx(fidx, ip, dst, ctx);
            if eff_ctx != Context::List {
                if let Some(bid) = BuiltinId::from_u16(id) {
                    let mut args = std::mem::take(&mut vm.list_buf);
                    let res = builtins::call_builtin(vm, bid, args.clone(), None, eff_ctx);
                    for a in args.drain(..) {
                        if a.is_heap() {
                            vm.heap.release(a);
                        }
                    }
                    if vm.list_buf.is_empty() && args.capacity() > vm.list_buf.capacity() {
                        vm.list_buf = args;
                    }
                    res.map(|val| vm.set_reg_owned(base, dst, val))
                } else {
                    vm.exec_slow_op(op, fidx, fid, ip, base, last_ret, &mut host_return)
                }
            } else {
                vm.exec_slow_op(op, fidx, fid, ip, base, last_ret, &mut host_return)
            }
        } else if !vm.tied_scalars.is_empty()
            && (id == BuiltinId::Print as u16 || id == BuiltinId::Say as u16)
            && vm.list_buf.is_empty()
        {
            match pre_print_tied_underscore_cold(vm) {
                Ok(()) => vm.exec_slow_op(op, fidx, fid, ip, base, last_ret, &mut host_return),
                Err(e) => Err(e),
            }
        } else {
            vm.exec_slow_op(op, fidx, fid, ip, base, last_ret, &mut host_return)
        }
    } else {
        let mut skip_slow = false;
        match pre_slow_op_cold(vm, fidx, fid, ip, base, op, &mut skip_slow) {
            Ok(has_post) => {
                if skip_slow {
                    Ok(())
                } else {
                    let r = vm.exec_slow_op(op, fidx, fid, ip, base, last_ret, &mut host_return);
                    if !has_post {
                        r
                    } else if r.is_ok() {
                        post_slow_op_cold(vm, fidx, fid, ip, base, op)
                    } else {
                        post_slow_op_err_cold(vm);
                        r
                    }
                }
            }
            Err(e) => Err(e),
        }
    };

    if host_return {
        return Some(Ok(*last_ret));
    }
    if let Err(err) = step_res {
        return exec_outer_err_unwind_cold(vm, stop_depth, err);
    }
    None
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn try_jump_float_jit_cold<S: BuildHasher, F>(
    jit_loops: &mut HashMap<(usize, usize), Option<CompiledLoop>, S>,
    compile_fn: F,
    jit_rejected: &mut Vec<Vec<u64>>,
    jit_fid: usize,
    back_ip: usize,
    tgt: usize,
    ops: &[Op],
    const_vals: &[Value],
    regs: &mut [Value],
    heap: &mut Heap,
) -> bool
where
    F: for<'a> FnOnce(
        &'a mut HashMap<(usize, usize), Option<CompiledLoop>, S>,
        usize,
        usize,
        &[Op],
        usize,
        &[Value],
    ) -> Option<&'a CompiledLoop>,
{
    let compiled_opt = if jit_loops.contains_key(&(jit_fid, back_ip)) {
        jit_loops.get(&(jit_fid, back_ip)).and_then(|c| c.as_ref())
    } else {
        let c = compile_fn(jit_loops, jit_fid, back_ip, ops, tgt, const_vals);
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
    };
    if let Some(jit) = compiled_opt {
        if jit.run(regs, const_vals, heap, true) {
            return true;
        }
        // Blacklist loops that deopt (e.g. persistent i48 overflow in LCG loops)
        // so the interpreter does not re-enter and deopt on every iteration.
        if jit_fid >= jit_rejected.len() {
            jit_rejected.resize_with(jit_fid + 1, Vec::new);
        }
        let bits = &mut jit_rejected[jit_fid];
        let w = back_ip >> 6;
        if w >= bits.len() {
            bits.resize(w + 1, 0);
        }
        bits[w] |= 1u64 << (back_ip & 63);
        false
    } else {
        false
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn try_for_int_step_jit_or_fast<S: BuildHasher, F>(
    disable_jit: bool,
    jit_loops: &mut HashMap<(usize, usize), Option<CompiledLoop>, S>,
    compile_fn: F,
    jit_rejected: &mut Vec<Vec<u64>>,
    jit_fid: usize,
    back_ip: usize,
    loop_target: usize,
    ops: &[Op],
    const_vals: &[Value],
    regs: &mut [Value],
    heap: &mut Heap,
    allow_fast_arrays: bool,
    idx: Reg,
    limit: Reg,
    step: i8,
    inclusive: bool,
    next: i64,
    il: i64,
    last_non_jit_back_ip: &mut usize,
    ip: &mut usize,
) -> bool
where
    F: for<'a> FnOnce(
        &'a mut HashMap<(usize, usize), Option<CompiledLoop>, S>,
        usize,
        usize,
        &[Op],
        usize,
        &[Value],
    ) -> Option<&'a CompiledLoop>,
{
    let jit_ran = if !disable_jit {
        let is_rej = jit_rejected
            .get(jit_fid)
            .and_then(|bits| bits.get(back_ip >> 6))
            .is_some_and(|w| (w & (1u64 << (back_ip & 63))) != 0);
        if is_rej {
            false
        } else {
            let compiled_opt = if jit_loops.contains_key(&(jit_fid, back_ip)) {
                jit_loops.get(&(jit_fid, back_ip)).and_then(|c| c.as_ref())
            } else {
                // Fast inline rejection of obvious non-JIT loops (OO/hash/call/regex/alloc)
                // avoids faulting cold `jit.rs` code pages into RSS on non-numeric scripts.
                let maybe_jit = ops[loop_target..back_ip].iter().all(|o| {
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
                            | Op::NewArray { .. }
                            | Op::NewHash { .. }
                            | Op::NewHashRef1 { .. }
                            | Op::NewHashRef2 { .. }
                            | Op::NewHashRefFromList { .. }
                            | Op::NewArrayRef1 { .. }
                            | Op::NewArrayRefFromList { .. }
                            | Op::NewArrayFromList { .. }
                    )
                });
                let c = if maybe_jit {
                    compile_fn(
                        jit_loops,
                        jit_fid,
                        back_ip,
                        ops,
                        loop_target,
                        const_vals,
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
                    *last_non_jit_back_ip = back_ip;
                }
                c
            };
            if let Some(jit) = compiled_opt {
                if jit.run(regs, const_vals, heap, allow_fast_arrays) {
                    true
                } else {
                    if jit_fid >= jit_rejected.len() {
                        jit_rejected.resize_with(jit_fid + 1, Vec::new);
                    }
                    let bits = &mut jit_rejected[jit_fid];
                    let w = back_ip >> 6;
                    if w >= bits.len() {
                        bits.resize(w + 1, 0);
                    }
                    bits[w] |= 1u64 << (back_ip & 63);
                    *last_non_jit_back_ip = back_ip;
                    false
                }
            } else {
                false
            }
        }
    } else {
        false
    };
    if jit_ran {
        return true;
    }
    // Portable zero-JIT fast arithmetic loop (closes GAP-15 on non-ARM64 platforms & PERLRS_NO_JIT=1)
    if loop_target + 1 == back_ip && step != 0 {
        if let Op::Add { dst: ad, a: aa, b: ab } | Op::AddNoWarnLhs { dst: ad, a: aa, b: ab } = ops[loop_target] {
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
                            *ip = loop_target;
                        }
                        return true;
                    }
                }
            }
        }
    }
    *last_non_jit_back_ip = back_ip;
    false
}

#[inline(never)]
fn fast_new_hash_ref_from_list(
    heap: &mut Heap,
    list_buf: &mut Vec<Value>,
    regs: &mut [Value],
    dst: Reg,
) -> bool {
    let len = list_buf.len();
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
            return true;
        }
        return false;
    }
    let mut i = 0;
    while i < len {
        if !list_buf[i].is_small_str() {
            return false;
        }
        i += 2;
    }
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
    true
}

#[inline(never)]
fn try_new_array_from_list_peephole(
    ops: &[Op],
    ip: usize,
    dst: Reg,
    list_buf: &mut Vec<Value>,
    regs: &mut [Value],
    heap: &mut Heap,
) -> bool {
    if !matches!(
        (ops[ip], ops[ip + 1], ops[ip + 2], ops[ip + 3], ops[ip + 4]),
        (
            Op::NewArray { dst: r_arr },
            Op::ClearList,
            Op::ArrayToList { arr: r_src },
            Op::AssignListToArray { dst: r_dst },
            Op::ClearReg { reg: r_clr },
        ) if r_src == dst && r_clr == dst && r_dst == r_arr && r_arr != dst
    ) {
        return false;
    }
    let all_plain = list_buf.iter().all(|v| match v.as_heap() {
        None => true,
        Some(id) => !matches!(
            heap.get(id),
            Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
        ),
    });
    if !all_plain {
        return false;
    }
    if let Op::NewArray { dst: r_arr } = ops[ip] {
        let mut vec = heap.take_scratch_vec();
        vec.extend(list_buf.drain(..));
        let id = heap.alloc(HeapObj::Array(vec));
        let slot = &mut regs[r_arr as usize];
        let old = *slot;
        *slot = Value::from_heap(id);
        if old.is_heap() {
            heap.release(old);
        }
        let tslot = &mut regs[dst as usize];
        let told = *tslot;
        *tslot = Value::UNDEF;
        if told.is_heap() {
            heap.release(told);
        }
        return true;
    }
    false
}

#[inline(never)]
fn hash_inc_int_key(heap: &mut Heap, tid: GcId, ki: i64, delta: i64) -> Value {
    let mut buf = [0u8; 24];
    let len = write_i64_at_ptr(ki, buf.as_mut_ptr());
    if len <= 6 {
        let skv = small_str_from_bytes(&buf[..len]);
        match heap.get_mut(tid) {
            Some(HeapObj::Hash(m)) => m.try_inc_small_key(skv, delta),
            _ => Value::UNDEF,
        }
    } else if len <= 15 {
        let mk = pack_med_key(&buf[..len]);
        match heap.get_mut(tid) {
            Some(HeapObj::Hash(m)) => m.try_inc_med_key(mk, delta),
            _ => Value::UNDEF,
        }
    } else {
        Value::UNDEF
    }
}

#[inline(never)]
fn fast_match_signed_int_regex(
    tv: Value,
    heap: &Heap,
    allow_minus: bool,
    allow_trailing_nl: bool,
    is_ascii_aa: bool,
) -> Option<bool> {
    if let Some(n) = tv.as_inline_int() {
        Some(allow_minus || n >= 0)
    } else if let Some((b, l)) = tv.as_small_str() {
        let slice = &b[..l];
        if slice.is_ascii() || is_ascii_aa {
            Some(crate::regex_engine::match_signed_int_bytes(slice, allow_minus, allow_trailing_nl).is_some())
        } else {
            None
        }
    } else if let Some(id) = tv.as_heap() {
        match heap.get(id) {
            Some(HeapObj::Str(s)) if s.is_ascii() || is_ascii_aa => {
                Some(crate::regex_engine::match_signed_int_bytes(s.as_bytes(), allow_minus, allow_trailing_nl).is_some())
            }
            _ => None,
        }
    } else {
        None
    }
}

#[cfg(all(unix, not(target_arch = "wasm32")))]
#[inline(never)]
fn fast_syswrite_builtin<F, E>(
    heap: &mut Heap,
    list_buf: &mut Vec<Value>,
    write_fd: F,
) -> Option<Value>
where
    F: FnOnce(i32, &[u8]) -> Result<usize, E>,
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
                    Some(HeapObj::Str(s)) => Some(write_fd(fd, s.as_bytes())),
                    _ => None,
                };
                if let Some(Ok(n)) = write_res {
                    list_buf.clear();
                    if fh_arg.is_heap() { heap.release(fh_arg); }
                    if sv.is_heap() { heap.release(sv); }
                    return Some(Value::from_i48_unchecked(n as i64));
                }
            }
        }
    }
    None
}

#[inline(never)]
fn materialize_args_array(
    heap: &mut Heap,
    frame: &mut CallFrame,
    regs: &mut [Value],
    dst: Reg,
    arg_stack: &[Value],
    arg_base: usize,
    arg_len: usize,
) {
    let aid = if let Some(id) = frame.args_id {
        id
    } else {
        let mut items = heap.take_scratch_vec();
        items.extend_from_slice(&arg_stack[arg_base..arg_base + arg_len]);
        for &v in &items {
            if v.is_heap() {
                heap.retain(v);
            }
        }
        let id = heap.alloc(HeapObj::Array(items));
        frame.args_id = Some(id);
        id
    };
    heap.retain_id(aid);
    let slot = &mut regs[dst as usize];
    let old = *slot;
    *slot = Value::from_heap(aid);
    if old.is_heap() {
        heap.release(old);
    }
}

#[inline(never)]
fn fast_list_buf_tail_to_array(
    heap: &mut Heap,
    regs: &[Value],
    list_buf: &[Value],
    isa_array_mask: u64,
    dst: Reg,
    from: u16,
    hot_slow_mask: u8,
) -> bool {
    if (hot_slow_mask & HOT_SLOW_ARR_ASSIGN) != 0 {
        return false;
    }
    let f = from as usize;
    let tv = regs[dst as usize];
    if let Some(id) = tv.as_ref_target(heap).or_else(|| tv.as_heap()) {
        if (isa_array_mask & (1u64 << (id.0 & 63))) != 0 {
            return false;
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
            return true;
        }
    }
    false
}

#[inline(never)]
fn fast_assign_list_to_array(
    heap: &mut Heap,
    regs: &[Value],
    list_buf: &mut Vec<Value>,
    isa_array_mask: u64,
    dst: Reg,
    hot_slow_mask: u8,
) -> bool {
    if (hot_slow_mask & HOT_SLOW_ARR_ASSIGN) != 0 {
        return false;
    }
    let tv = regs[dst as usize];
    if let Some(id) = tv.as_ref_target(heap).or_else(|| tv.as_heap()) {
        if (isa_array_mask & (1u64 << (id.0 & 63))) != 0 {
            return false;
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
            return true;
        }
    }
    false
}

#[inline(never)]
fn clone_retain_upvals(
    heap: &mut Heap,
    upval_vec_pool: &mut Vec<Vec<GcId>>,
    uptr: *const GcId,
    ulen: usize,
) -> Vec<GcId> {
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
}

#[inline(never)]
fn fast_make_closure(
    heap: &mut Heap,
    regs: &mut [Value],
    dst: Reg,
    proto_fid: u32,
    descs: &[UpvalDesc],
    package: SymId,
) -> bool {
    for d in descs {
        if !d.is_local || !d.is_cell {
            return false;
        }
    }
    let mut upvals = heap.take_gcid_vec(descs.len());
    for d in descs {
        if let Some(uid) = regs[d.index as usize].as_heap() {
            heap.retain_id(uid);
            upvals.push(uid);
        } else {
            for uid in upvals {
                heap.release_id(uid);
            }
            return false;
        }
    }
    let cid = heap.alloc(HeapObj::Closure {
        func_id: proto_fid,
        upvalues: crate::gc::CompactGcIds::from_vec(upvals),
        package,
    });
    let slot = &mut regs[dst as usize];
    let old = *slot;
    *slot = Value::from_heap(cid);
    if old.is_heap() {
        heap.release(old);
    }
    true
}

#[inline(never)]
fn hash_get_int_key(heap: &Heap, id: GcId, ki: i64) -> Option<Value> {
    let mut buf = [0u8; 24];
    let len = write_i64_at_ptr(ki, buf.as_mut_ptr());
    let tid = heap.resolve_hash_id(id)?;
    let Some(HeapObj::Hash(m)) = heap.get(tid) else {
        return None;
    };
    if len <= 6 {
        let skv = small_str_from_bytes(&buf[..len]);
        Some(m.get_by_val(skv, "").unwrap_or(Value::UNDEF))
    } else {
        let ks = utf8_str_or_empty(&buf[..len]);
        Some(m.get_str(ks).unwrap_or(Value::UNDEF))
    }
}

#[inline(never)]
fn fast_make_ref(heap: &mut Heap, regs: &mut [Value], dst: Reg, src: Reg) -> bool {
    let v = regs[src as usize];
    if let Some(raw_tid) = v.as_heap() {
        let tid = match heap.get(raw_tid) {
            Some(HeapObj::LvalueElem { container, key, is_hash: false })
                if key.is_undef()
                    && matches!(heap.get(*container), Some(HeapObj::ScalarCell(_))) =>
            {
                *container
            }
            _ => raw_tid,
        };
        let rv = heap.alloc_ref(tid);
        let slot = &mut regs[dst as usize];
        let old_dst = *slot;
        *slot = rv;
        if old_dst.is_heap() {
            heap.release(old_dst);
        }
        return true;
    }
    false
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_call_method_leaf(
    heap: &mut Heap,
    regs: &mut [Value],
    list_buf: &mut Vec<Value>,
    subs: &[CompiledSub],
    method_ic16: &[(SymId, SymId, u32, SymId, GcId); 16],
    dst: Reg,
    invocant: Reg,
    method: SymId,
    max_arr_len: usize,
) -> bool {
    let inv = regs[invocant as usize];
    let Some((tid, pkg)) = heap.resolve_blessed_id_and_pkg(inv) else {
        return false;
    };
    let slot_idx = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
    let (cp, cm, hit_fid, _, hit_cid) = method_ic16[slot_idx];
    if cp != pkg || cm != method || hit_fid == u32::MAX || hit_cid != GcId(0) {
        return false;
    }
    let leaf_opt = subs[hit_fid as usize].leaf_method.as_deref().copied().or_else(|| {
        let (fwd_m, pass_arg1) = subs[hit_fid as usize].forward_method?;
        let args_ok = if pass_arg1 { list_buf.len() == 1 } else { list_buf.is_empty() };
        if args_ok {
            let fs = ((pkg.0.wrapping_mul(31) ^ fwd_m.0) & 15) as usize;
            let (fp, fm, ffid, _, fcid) = method_ic16[fs];
            if fp == pkg && fm == fwd_m && ffid != u32::MAX && fcid == GcId(0) {
                return subs[ffid as usize].leaf_method.as_deref().copied();
            }
        }
        None
    });
    let Some(leaf) = leaf_opt else {
        return false;
    };
    let arg0_int = if !list_buf.is_empty() {
        list_buf[0].as_inline_int()
    } else {
        None
    };
    let executed = if leaf.len == 1 {
        match (leaf.ops[0], heap.get_container_mut_fast(tid)) {
            (LeafOp::HashInc { key, delta, is_post }, Some(HeapObj::Hash(m))) => {
                let old_v = m.try_inc_int(key, None, delta as i64);
                if let Some(old_i) = old_v.as_inline_int() {
                    Some(if is_post {
                        old_v
                    } else {
                        Value::from_i48_unchecked(old_i + delta as i64)
                    })
                } else {
                    None
                }
            }
            (LeafOp::HashAddArg { key }, Some(HeapObj::Hash(m))) => {
                if let Some(delta) = arg0_int {
                    let old_v = m.try_inc_int(key, None, delta);
                    old_v
                        .as_inline_int()
                        .map(|old_i| Value::from_i48_unchecked(old_i + delta))
                } else {
                    None
                }
            }
            (LeafOp::HashGet { key }, Some(HeapObj::Hash(m))) => {
                Some(m.get_by_val(key, "").unwrap_or(Value::UNDEF))
            }
            (LeafOp::ArrayInc { idx, delta, is_post }, Some(HeapObj::Array(arr))) => {
                let ui = idx as usize;
                if ui < arr.len() {
                    let old = arr[ui];
                    if let Some(old_i) = old.as_inline_int() {
                        let nxt_i = old_i + delta as i64;
                        if (INT48_MIN..=INT48_MAX).contains(&nxt_i) {
                            let nxt = Value::from_i48_unchecked(nxt_i);
                            arr[ui] = nxt;
                            Some(if is_post { old } else { nxt })
                        } else {
                            None
                        }
                    } else if old.is_undef() {
                        let nxt = Value::from_i48_unchecked(delta as i64);
                        arr[ui] = nxt;
                        Some(if is_post { Value::ZERO } else { nxt })
                    } else {
                        None
                    }
                } else {
                    exec_leaf_method_general(heap, tid, leaf, arg0_int, max_arr_len)
                }
            }
            (LeafOp::ArrayAddArg { idx }, Some(HeapObj::Array(arr))) => {
                if let Some(delta) = arg0_int {
                    let ui = idx as usize;
                    if ui < arr.len() {
                        let old = arr[ui];
                        if let Some(old_i) = old.as_inline_int() {
                            let nxt_i = old_i + delta;
                            if (INT48_MIN..=INT48_MAX).contains(&nxt_i) {
                                let nxt = Value::from_i48_unchecked(nxt_i);
                                arr[ui] = nxt;
                                Some(nxt)
                            } else {
                                None
                            }
                        } else {
                            exec_leaf_method_general(heap, tid, leaf, arg0_int, max_arr_len)
                        }
                    } else {
                        exec_leaf_method_general(heap, tid, leaf, arg0_int, max_arr_len)
                    }
                } else {
                    None
                }
            }
            (LeafOp::ArrayGet { idx }, Some(HeapObj::Array(arr))) => {
                Some(arr.get(idx as usize).copied().unwrap_or(Value::UNDEF))
            }
            _ => exec_leaf_method_general(heap, tid, leaf, arg0_int, max_arr_len),
        }
    } else {
        exec_leaf_method_general(heap, tid, leaf, arg0_int, max_arr_len)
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
        return true;
    }
    false
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn try_get_global_arr_const_idx(
    ops: &[Op],
    ip: usize,
    ops_len: usize,
    dst: Reg,
    cid: GcId,
    const_vals: &[Value],
    heap: &mut Heap,
    regs: &mut [Value],
) -> usize {
    if let Op::ArrayGetImm { dst: out_r, target: it, idx } = ops[ip] {
        if it == dst
            && (out_r == dst
                || !matches!(ops.get(ip + 1), Some(Op::ArrayGetImm { target: t2, .. }) if *t2 == dst))
        {
            if let Some(HeapObj::Array(arr)) = heap.get(cid) {
                let rv = arr.get(idx as usize).copied().unwrap_or(Value::UNDEF);
                if let Some(rid) = rv.as_heap() {
                    if matches!(heap.get(rid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })) {
                        return 0;
                    }
                    heap.retain(rv);
                }
                let slot = &mut regs[out_r as usize];
                let old_out = *slot;
                *slot = rv;
                if old_out.is_heap() {
                    heap.release(old_out);
                }
                return 1;
            }
        }
        return 0;
    }
    if ip + 1 < ops_len {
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
                            if let Some(rid) = rv.as_heap() {
                                if matches!(heap.get(rid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })) {
                                    return 0;
                                }
                                heap.retain(rv);
                            }
                            let slot = &mut regs[out_r as usize];
                            let old_out = *slot;
                            *slot = rv;
                            if old_out.is_heap() {
                                heap.release(old_out);
                            }
                            return 2;
                        }
                    }
                }
            }
        }
    }
    0
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn try_load_global_inc_store(
    ops: &[Op],
    ip: usize,
    dst: Reg,
    pkg: SymId,
    name: SymId,
    cid: GcId,
    heap: &mut Heap,
    regs: &mut [Value],
) -> bool {
    if let (
        Op::Inc { reg },
        Op::StoreGlobal { sigil: GlobalSigil::Scalar, pkg: sp, name: sn, src },
    ) = (ops[ip], ops[ip + 1])
    {
        if reg == dst && sp == pkg && sn == name && src == dst {
            if let Some(HeapObj::ScalarCell(ref mut inner)) = heap.get_container_mut_fast(cid) {
                if let Some(i) = inner.as_inline_int() {
                    if i < INT48_MAX {
                        let nv = Value::from_i48_unchecked(i + 1);
                        *inner = nv;
                        let slot = &mut regs[dst as usize];
                        let old = *slot;
                        *slot = nv;
                        if old.is_heap() { heap.release(old); }
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[inline(never)]
fn fast_append_str_heap(
    heap: &mut Heap,
    regs: &mut [Value],
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    dst: Reg,
    vd: Value,
    vs: Value,
) -> bool {
    if let Some(did) = vd.as_heap() {
        if heap.rc_of(did) == 1 && matches!(heap.get(did), Some(HeapObj::Str(_))) {
            let mut sbuf = [0u8; 64];
            if let Some(len_s) = write_val_fast(vs, heap, &mut sbuf) {
                let tail = utf8_str_or_empty(&sbuf[..len_s]);
                let tail_hint = str_bytes_encoding_state(&sbuf[..len_s]);
                if let Some((is_ascii, new_len)) =
                    append_str_preserve_state_hint(heap, did, tail, tail_hint)
                {
                    if is_ascii {
                        *ascii_str_cache = Some((did, heap.slot_gen(did), new_len));
                    } else if ascii_str_cache.is_some_and(|(id, _, _)| id == did) {
                        *ascii_str_cache = None;
                    }
                    return true;
                }
            }
        }
    }
    let mut stack = [0u8; 64];
    if let Some(len_a) = write_val_fast(vd, heap, &mut stack) {
        if let Some(len_b) = write_val_fast(vs, heap, &mut stack[len_a..]) {
            let total = len_a + len_b;
            let s = utf8_str_or_empty(&stack[..total]);
            let nv = heap.alloc_str_val(s);
            if let Some(nid) = nv.as_heap() {
                set_slot_encoding_state(heap, nid, str_bytes_encoding_state(&stack[..total]));
            }
            let slot = &mut regs[dst as usize];
            let old = *slot;
            *slot = nv;
            if old.is_heap() { heap.release(old); }
            return true;
        }
    }
    false
}

#[inline(never)]
fn hash_exists_non_small_key(heap: &Heap, tid: GcId, kv: Value) -> Option<bool> {
    let Some(HeapObj::Hash(m)) = heap.get(tid) else {
        return None;
    };
    if let Some(kid) = kv.as_heap() {
        if let Some(HeapObj::Str(s)) = heap.get(kid) {
            Some(m.contains_key(s))
        } else {
            None
        }
    } else if let Some(i) = kv.as_inline_int() {
        let mut ibuf = [0u8; 24];
        let n = write_i64_at_ptr(i, ibuf.as_mut_ptr());
        let s = utf8_str_or_empty(&ibuf[..n]);
        Some(m.contains_key(s))
    } else {
        None
    }
}

#[inline(never)]
fn fast_concat_inplace_same_dst_heap(
    heap: &mut Heap,
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    va: Value,
    vb: Value,
    max_str_bytes: usize,
) -> bool {
    let Some(aid) = va.as_heap() else {
        return false;
    };
    let Some(bid) = vb.as_heap() else {
        return false;
    };
    if aid == bid || heap.rc_of(aid) != 1 {
        return false;
    }
    let Some(HeapObj::Str(ref dst_s)) = heap.get(aid) else {
        return false;
    };
    let cur_len = dst_s.len();
    let Some(HeapObj::Str(ref s)) = heap.get(bid) else {
        return false;
    };
    if !s.is_ascii() || cur_len.saturating_add(s.len()) > max_str_bytes {
        return false;
    }
    let tail = s.as_str();
    // SAFETY: `bid != aid` and `heap.append_str_in_place` only mutates slot `aid`.
    let tail_detached = unsafe {
        std::str::from_utf8_unchecked(std::slice::from_raw_parts(tail.as_ptr(), tail.len()))
    };
    let Some((is_ascii, new_len)) =
        append_str_preserve_state_hint(heap, aid, tail_detached, 1)
    else {
        return false;
    };
    if is_ascii {
        *ascii_str_cache = Some((aid, heap.slot_gen(aid), new_len));
    } else if ascii_str_cache.is_some_and(|(cid, _, _)| cid == aid) {
        *ascii_str_cache = None;
    }
    true
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_concat_inplace_store_cell<S: std::hash::BuildHasher>(
    heap: &mut Heap,
    regs: &mut [Value],
    ops: &[Op],
    ip: &mut usize,
    pos_map: &mut PosTable,
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    readonly_ids: &HashMap<GcId, u32, S>,
    sv_undef_cell: Option<GcId>,
    sv_yes_cell: Option<GcId>,
    sv_no_cell: Option<GcId>,
    dst: Reg,
    lhs_reg: Reg,
    va: Value,
    vb: Value,
    const_rhs: Option<&[u8]>,
    max_str_bytes: usize,
) -> bool {
    let next_ip = *ip;
    let Some(Op::StoreCell { cell, src }) = ops.get(next_ip).copied() else {
        return false;
    };
    if src != dst || cell == dst || cell == lhs_reg || next_ip < 2 {
        return false;
    }
    let Some(aid) = va.as_heap() else {
        return false;
    };
    if vb.as_heap() == Some(aid) {
        return false;
    }
    let Some(cid) = regs[cell as usize].as_heap() else {
        return false;
    };
    if Some(cid) == sv_undef_cell || Some(cid) == sv_yes_cell || Some(cid) == sv_no_cell {
        return false;
    }
    if !readonly_ids.is_empty()
        && (readonly_ids.get(&cid).copied() == Some(heap.slot_gen(cid))
            || readonly_ids.get(&aid).copied() == Some(heap.slot_gen(aid)))
    {
        return false;
    }
    let Some(HeapObj::ScalarCell(cell_val)) = heap.get(cid) else {
        return false;
    };
    if *cell_val != va {
        return false;
    }
    let dst_holds_aid = dst != lhs_reg && regs[dst as usize] == va;
    let expected_rc = 2u32 + u32::from(dst_holds_aid);
    if heap.rc_of(aid) != expected_rc {
        return false;
    }
    let cur_len = {
        let Some(aslot) = heap.slot(aid) else {
            return false;
        };
        if aslot.header.blessed().is_some() {
            return false;
        }
        let HeapObj::Str(ref cur_s) = aslot.obj else {
            return false;
        };
        cur_s.len()
    };
    // Verify `lhs_reg` is a temporary loaded from `cell` on the straight-line path right before `Concat`.
    let concat_ip = next_ip - 1;
    let scan_start = concat_ip.saturating_sub(16);
    let mut loaded_from_cell = false;
    for k in (scan_start..concat_ip).rev() {
        match ops[k] {
            Op::LoadCell { dst: lc_dst, cell: lc_cell } if lc_dst == lhs_reg && lc_cell == cell => {
                loaded_from_cell = true;
                break;
            }
            Op::Jump { .. }
            | Op::JumpIfDefined { .. }
            | Op::JumpIfFalse { .. }
            | Op::JumpIfTrue { .. }
            | Op::JumpUnlessNumCmp { .. }
            | Op::Return { .. }
            | Op::CallMethod { .. }
            | Op::CallMethodDyn { .. }
            | Op::EvalString { .. } => {
                break;
            }
            _ => {}
        }
    }
    if !loaded_from_cell {
        return false;
    }
    let mut sbuf = [0u8; 64];
    let owned_rhs: Option<String>;
    let rhs_str: &str = if let Some(cb) = const_rhs {
        if !cb.is_ascii() || cur_len.saturating_add(cb.len()) > max_str_bytes {
            return false;
        }
        utf8_str_or_empty(cb)
    } else if let Some((bb, bl)) = vb.as_small_str() {
        if !bb[..bl].is_ascii() || cur_len.saturating_add(bl) > max_str_bytes {
            return false;
        }
        sbuf[..bl].copy_from_slice(&bb[..bl]);
        utf8_str_or_empty(&sbuf[..bl])
    } else if let Some(bid) = vb.as_heap() {
        let Some(bslot) = heap.slot(bid) else {
            return false;
        };
        if bslot.header.blessed().is_some() || bslot.header.is_utf8() {
            return false;
        }
        let HeapObj::Str(ref s) = bslot.obj else {
            return false;
        };
        if !s.is_ascii() || cur_len.saturating_add(s.len()) > max_str_bytes {
            return false;
        }
        let blen = s.len();
        if blen <= sbuf.len() {
            sbuf[..blen].copy_from_slice(s.as_bytes());
            utf8_str_or_empty(&sbuf[..blen])
        } else {
            owned_rhs = Some(s.clone());
            owned_rhs.as_deref().unwrap_or("")
        }
    } else {
        return false;
    };
    let Some((is_ascii, new_len)) = append_str_preserve_state_hint(heap, aid, rhs_str, 1) else {
        return false;
    };
    // Release the temporary `lhs_reg` reference so `aid` returns to unique ownership in `cell`.
    regs[lhs_reg as usize] = Value::UNDEF;
    heap.release(va);
    if !pos_map.is_empty() {
        pos_map.remove(&PosKey::Cell(cid, heap.slot_gen(cid)));
    }
    if is_ascii {
        *ascii_str_cache = Some((aid, heap.slot_gen(aid), new_len));
    } else if ascii_str_cache.is_some_and(|(cid_cache, _, _)| cid_cache == aid) {
        *ascii_str_cache = None;
    }
    if matches!(ops.get(next_ip + 1), Some(Op::ClearReg { reg }) if *reg == dst) {
        let slot = &mut regs[dst as usize];
        let old = *slot;
        if old.is_heap() {
            *slot = Value::UNDEF;
            heap.release(old);
        }
        *ip = next_ip + 2;
    } else {
        if !dst_holds_aid {
            heap.retain(va);
            let slot = &mut regs[dst as usize];
            let old = *slot;
            *slot = va;
            if old.is_heap() {
                heap.release(old);
            }
        }
        *ip = next_ip + 1;
    }
    true
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_concat_inplace_move<S: std::hash::BuildHasher>(
    heap: &mut Heap,
    regs: &mut [Value],
    ops: &[Op],
    ip: &mut usize,
    base: usize,
    pos_map: &mut PosTable,
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    readonly_ids: &HashMap<GcId, u32, S>,
    dst: Reg,
    lhs_reg: Reg,
    va: Value,
    vb: Value,
    const_rhs: Option<&[u8]>,
    max_str_bytes: usize,
) -> bool {
    let next_ip = *ip;
    if !matches!(
        ops.get(next_ip),
        Some(Op::Move { dst: mv_dst, src: mv_src }) if *mv_dst == lhs_reg && *mv_src == dst
    ) {
        return false;
    }
    let Some(aid) = va.as_heap() else {
        return false;
    };
    if vb.as_heap() == Some(aid) {
        return false;
    }
    if !readonly_ids.is_empty() && readonly_ids.get(&aid).copied() == Some(heap.slot_gen(aid)) {
        return false;
    }
    let dst_holds_aid = dst != lhs_reg && regs[dst as usize] == va;
    let expected_rc = 1u32 + u32::from(dst_holds_aid);
    if heap.rc_of(aid) != expected_rc {
        return false;
    }
    let cur_len = {
        let Some(aslot) = heap.slot(aid) else {
            return false;
        };
        if aslot.header.blessed().is_some() {
            return false;
        }
        let HeapObj::Str(ref cur_s) = aslot.obj else {
            return false;
        };
        cur_s.len()
    };
    let mut sbuf = [0u8; 8];
    let rhs_str: &str = if let Some(cb) = const_rhs {
        if !cb.is_ascii() || cur_len.saturating_add(cb.len()) > max_str_bytes {
            return false;
        }
        utf8_str_or_empty(cb)
    } else if let Some((bb, bl)) = vb.as_small_str() {
        if !bb[..bl].is_ascii() || cur_len.saturating_add(bl) > max_str_bytes {
            return false;
        }
        sbuf[..bl].copy_from_slice(&bb[..bl]);
        utf8_str_or_empty(&sbuf[..bl])
    } else if let Some(bid) = vb.as_heap() {
        let Some(bslot) = heap.slot(bid) else {
            return false;
        };
        if bslot.header.blessed().is_some() || bslot.header.is_utf8() {
            return false;
        }
        let HeapObj::Str(ref s) = bslot.obj else {
            return false;
        };
        if !s.is_ascii() || cur_len.saturating_add(s.len()) > max_str_bytes {
            return false;
        }
        let tail = s.as_str();
        // SAFETY: `bid != aid` and `heap.append_str_in_place` only mutates slot `aid`.
        let tail_ptr = tail.as_ptr();
        let tail_len = tail.len();
        let tail_detached = unsafe { std::str::from_utf8_unchecked(std::slice::from_raw_parts(tail_ptr, tail_len)) };
        let Some((is_ascii, new_len)) =
            append_str_preserve_state_hint(heap, aid, tail_detached, 1)
        else {
            return false;
        };
        if !pos_map.is_empty() {
            pos_map.remove(&PosKey::Local(base + lhs_reg as usize));
        }
        if is_ascii {
            *ascii_str_cache = Some((aid, heap.slot_gen(aid), new_len));
        } else if ascii_str_cache.is_some_and(|(cid, _, _)| cid == aid) {
            *ascii_str_cache = None;
        }
        if matches!(ops.get(next_ip + 1), Some(Op::ClearReg { reg }) if *reg == dst) {
            let slot = &mut regs[dst as usize];
            let old = *slot;
            if old.is_heap() {
                *slot = Value::UNDEF;
                heap.release(old);
            }
            *ip = next_ip + 2;
        } else {
            if !dst_holds_aid {
                heap.retain(va);
                let slot = &mut regs[dst as usize];
                let old = *slot;
                *slot = va;
                if old.is_heap() {
                    heap.release(old);
                }
            }
            *ip = next_ip + 1;
        }
        return true;
    } else {
        return false;
    };
    let Some((is_ascii, new_len)) = append_str_preserve_state_hint(heap, aid, rhs_str, 1) else {
        return false;
    };
    if !pos_map.is_empty() {
        pos_map.remove(&PosKey::Local(base + lhs_reg as usize));
    }
    if is_ascii {
        *ascii_str_cache = Some((aid, heap.slot_gen(aid), new_len));
    } else if ascii_str_cache.is_some_and(|(cid, _, _)| cid == aid) {
        *ascii_str_cache = None;
    }
    if matches!(ops.get(next_ip + 1), Some(Op::ClearReg { reg }) if *reg == dst) {
        let slot = &mut regs[dst as usize];
        let old = *slot;
        if old.is_heap() {
            *slot = Value::UNDEF;
            heap.release(old);
        }
        *ip = next_ip + 2;
    } else {
        if !dst_holds_aid {
            heap.retain(va);
            let slot = &mut regs[dst as usize];
            let old = *slot;
            *slot = va;
            if old.is_heap() {
                heap.release(old);
            }
        }
        *ip = next_ip + 1;
    }
    true
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_concat_stack_buf(
    heap: &mut Heap,
    regs: &mut [Value],
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    dst: Reg,
    a: Reg,
    b: Reg,
    va: Value,
    vb: Value,
) -> bool {
    let mut stack = [0u8; 64];
    if let Some(len_a) = write_val_fast(va, heap, &mut stack) {
        if let Some(len_b) = write_val_fast(vb, heap, &mut stack[len_a..]) {
            let total = len_a + len_b;
            if !stack[..total].is_ascii() {
                return false;
            }
            let s = utf8_str_or_empty(&stack[..total]);
            if total > 6 && dst != b {
                if let Some(did) = regs[dst as usize].as_heap() {
                    if heap.rc_of(did) == 1 {
                        if let Some(HeapObj::Str(ref mut ds)) = heap.get_mut(did) {
                            *ascii_str_cache = None;
                            if dst == a {
                                ds.push_str(utf8_str_or_empty(&stack[len_a..total]));
                            } else {
                                ds.clear();
                                ds.push_str(s);
                            }
                            return true;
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
            return true;
        }
    }
    false
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_concat_const_i64(
    heap: &mut Heap,
    regs: &mut [Value],
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    dst: Reg,
    src: Reg,
    affix: &[u8],
    ib: i64,
    is_suffix: bool,
) {
    if dst != src {
        if let Some(did) = regs[dst as usize].as_heap() {
            if heap.rc_of(did) == 1 {
                if let Some(HeapObj::Str(ref mut ds)) = heap.get_mut(did) {
                    *ascii_str_cache = None;
                    let mut ibuf = [0u8; 24];
                    let dl = write_i64_at_ptr(ib, ibuf.as_mut_ptr());
                    let digits = utf8_str_or_empty(&ibuf[..dl]);
                    let affix_s = utf8_str_or_empty(affix);
                    ds.clear();
                    ds.reserve(affix_s.len() + dl);
                    if is_suffix {
                        ds.push_str(digits);
                        ds.push_str(affix_s);
                    } else {
                        ds.push_str(affix_s);
                        ds.push_str(digits);
                    }
                    return;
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
}

#[inline(never)]
fn fast_build_range_list(regs: &[Value], list_buf: &mut Vec<Value>, lhs: Reg, rhs: Reg, hot_slow_mask: u8) -> bool {
    if (hot_slow_mask & HOT_SLOW_RANGE_LIST) != 0 {
        return false;
    }
    let a = regs[lhs as usize];
    let b = regs[rhs as usize];
    if let (Some(ia), Some(ib)) = (a.as_inline_int(), b.as_inline_int()) {
        if ia > ib {
            return true;
        }
        let cnt = ib - ia + 1;
        if cnt <= 4096 && list_buf.len().saturating_add(cnt as usize) <= 16 * 1024 * 1024 {
            list_buf.reserve(cnt as usize);
            for n in ia..=ib {
                list_buf.push(Value::from_i48_unchecked(n));
            }
            return true;
        }
    }
    false
}

#[inline(never)]
fn fast_array_to_list(
    heap: &mut Heap,
    regs: &[Value],
    list_buf: &mut Vec<Value>,
    ops: &[Op],
    ip: usize,
    arr: Reg,
    has_arg_lvalue_writer: bool,
) -> bool {
    if has_arg_lvalue_writer
        && matches!(
            ops.get(ip),
            Some(
                Op::CallNamed { .. }
                    | Op::CallValue { .. }
                    | Op::CallMethod { .. }
                    | Op::CallMethodDyn { .. }
            )
        )
    {
        return false;
    }
    let v = regs[arr as usize];
    if let Some(id) = v.as_ref_target(heap).or_else(|| v.as_heap()) {
        if let Some(HeapObj::Array(a)) = heap.get(id) {
            if has_arg_lvalue_writer
                && a.iter().any(|x| {
                    x.as_heap().is_some_and(|eid| {
                        matches!(
                            heap.get(eid),
                            Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
                        )
                    })
                })
            {
                return false;
            }
            let start = list_buf.len();
            list_buf.extend_from_slice(a);
            for &x in &list_buf[start..] {
                if x.is_heap() {
                    heap.retain(x);
                }
            }
            return true;
        }
    }
    false
}

#[inline(never)]
fn fast_bless_const<S: BuildHasher>(
    heap: &mut Heap,
    regs: &mut [Value],
    dst: Reg,
    obj: Reg,
    pkg: SymId,
    readonly_ids: &HashMap<GcId, u32, S>,
) -> bool {
    let ov = regs[obj as usize];
    if let Some(tid) = ov.as_blessable_or_target(heap) {
        if !readonly_ids.is_empty() && readonly_ids.get(&tid).copied() == Some(heap.slot_gen(tid)) {
            return false;
        }
        heap.set_blessed(tid, Some(pkg));
        heap.retain(ov);
        let slot = &mut regs[dst as usize];
        let old = *slot;
        *slot = ov;
        if old.is_heap() {
            heap.release(old);
        }
        return true;
    }
    false
}

#[inline(never)]
fn try_array_to_list_call_lvalues_cold(
    vm: &mut Vm,
    fidx: usize,
    fid: usize,
    ip: usize,
    base: usize,
    arr: Reg,
) -> VmResult<bool> {
    if !matches!(
        vm.subs[fid].ops.get(ip),
        Some(
            Op::CallNamed { .. }
                | Op::CallValue { .. }
                | Op::CallMethod { .. }
                | Op::CallMethodDyn { .. }
        )
    ) {
        return Ok(false);
    }
    let v = vm.reg_at(base + arr as usize);
    if !vm.overloads.is_empty() && vm.is_overloaded(v) {
        return Ok(false);
    }
    let Some(id) = v.as_ref_target(&vm.heap).or_else(|| v.as_heap()) else {
        return Ok(false);
    };
    if !vm.tied_arrays.is_empty() && vm.tied_arrays.get_live(id, &vm.heap).is_some() {
        return Ok(false);
    }
    if vm.frames[fidx].args_id == Some(id) {
        return Ok(false);
    }
    if id == vm.capture_arr_id && vm.caret_capture_dirty {
        vm.sync_caret_capture_array_checked()?;
    }
    let items: Vec<Value> = match vm.heap.get(id) {
        Some(HeapObj::Array(a)) => a.clone(),
        _ => return Ok(false),
    };
    vm.has_lvalue_substr = true;
    vm.list_buf.reserve(items.len());
    for (i, elem) in items.into_iter().enumerate() {
        if elem.as_heap().is_some_and(|eid| {
            matches!(
                vm.heap.get(eid),
                Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
            )
        }) {
            vm.heap.retain(elem);
            vm.list_buf.push(elem);
        } else {
            vm.heap.retain_id(id);
            let eid = vm.heap.alloc(HeapObj::LvalueElem {
                container: id,
                key: Value::from_i48_unchecked(i as i64),
                is_hash: false,
            });
            vm.list_buf.push(Value::from_heap(eid));
        }
    }
    Ok(true)
}

#[cold]
#[inline(never)]
fn try_foreach_iter_hole_alias_cold(
    vm: &mut Vm,
    fidx: usize,
    fid: usize,
    ip: usize,
    base: usize,
    idx_reg: Reg,
    list_arr: Reg,
    item_dst: Reg,
    end_target: u32,
) -> bool {
    if !vm.overloads.is_empty() || !vm.tied_arrays.is_empty() {
        return false;
    }
    let cur_ip = ip.saturating_sub(1);
    let ops = &vm.subs[fid].ops;
    let search_lo = cur_ip.saturating_sub(8);
    let mut na_ip = None;
    for j in (search_lo..cur_ip).rev() {
        if matches!(ops[j], Op::NewArrayFromList { dst } if dst == list_arr) {
            na_ip = Some(j);
            break;
        }
    }
    let Some(na_idx) = na_ip else { return false };
    if na_idx < 2 {
        return false;
    }
    let Op::ArrayToList { arr: arr_tmp } = ops[na_idx - 1] else {
        return false;
    };
    let (cl_idx, src_arr_reg_opt, src_arr_id) = if matches!(ops[na_idx - 2], Op::ClearList) {
        let src_v = vm.reg_at(base + arr_tmp as usize);
        let Some(id) = src_v.as_ref_target(&vm.heap).or_else(|| src_v.as_heap()) else {
            return false;
        };
        (na_idx - 2, Some(arr_tmp), id)
    } else if na_idx >= 3 && matches!(ops[na_idx - 3], Op::ClearList) {
        match ops[na_idx - 2] {
            Op::Move { dst, src } if dst == arr_tmp => {
                let src_v = vm.reg_at(base + src as usize);
                let Some(id) = src_v.as_ref_target(&vm.heap).or_else(|| src_v.as_heap()) else {
                    return false;
                };
                (na_idx - 3, Some(src), id)
            }
            Op::GetGlobalContainer { dst, sigil: GlobalSigil::Array, pkg, name } if dst == arr_tmp => {
                let Some(id) = vm.get_global_array_opt(pkg, name) else {
                    return false;
                };
                (na_idx - 3, None, id)
            }
            Op::GetUpvalContainer { dst, idx: uidx } if dst == arr_tmp => {
                let Some(&id) = vm.frames[fidx].upvalues.get(uidx as usize) else {
                    return false;
                };
                (na_idx - 3, None, id)
            }
            _ => return false,
        }
    } else {
        return false;
    };
    if !matches!(vm.heap.get(src_arr_id), Some(HeapObj::Array(_))) {
        return false;
    }
    let idx = vm.reg_at(base + idx_reg as usize).as_inline_int().unwrap_or(0);
    if idx < 0 {
        return false;
    }
    let uidx = idx as usize;

    // Case 1: `map/grep { ... } @arr` where `$_` is localized via SaveLocalGlobal and written immediately after ForeachIter.
    if matches!(
        ops.get(ip),
        Some(Op::StoreGlobal { sigil: GlobalSigil::Scalar, pkg, name, src })
            if *pkg == SymId::MAIN && *name == SymId::UNDERSCORE && *src == item_dst
    ) {
        let save_lo = cl_idx.saturating_sub(8);
        let has_save_local = ops[save_lo..cl_idx].iter().any(|o| {
            matches!(
                o,
                Op::SaveLocalGlobal { sigil: GlobalSigil::Scalar, pkg, name }
                    if *pkg == SymId::MAIN && *name == SymId::UNDERSCORE
            )
        });
        let alias_active = if uidx == 0 {
            vm.deleted_array_slots.contains_key(&src_arr_id)
        } else {
            matches!(
                vm.heap.get(vm.underscore_cell),
                Some(HeapObj::LvalueElem { container, is_hash: false, .. }) if *container == src_arr_id
            )
        };
        if has_save_local && alias_active {
            let list_v = vm.reg_at(base + list_arr as usize);
            let list_len = list_v
                .as_ref_target(&vm.heap)
                .or_else(|| list_v.as_heap())
                .and_then(|id| match vm.heap.get(id) {
                    Some(HeapObj::Array(a)) => Some(a.len()),
                    _ => None,
                })
                .unwrap_or(0);
            if uidx < list_len {
                vm.has_lvalue_substr = true;
                vm.regs[base + idx_reg as usize] = Value::from_i48_unchecked(idx + 1);
                vm.heap.retain_id(src_arr_id);
                let lv_id = vm.heap.alloc(HeapObj::LvalueElem {
                    container: src_arr_id,
                    key: Value::from_i48_unchecked(idx),
                    is_hash: false,
                });
                for e in &mut vm.scalar_ic4 {
                    e.0 = SymId::EMPTY;
                }
                let gid = vm.get_or_create_glob(SymId::MAIN, SymId::UNDERSCORE);
                let prev_cid = if let Some(HeapObj::Glob(g)) = vm.heap.get_mut(gid) {
                    std::mem::replace(&mut g.scalar, Some(lv_id))
                } else {
                    vm.heap.release_id(lv_id);
                    return false;
                };
                vm.underscore_cell = lv_id;
                if uidx == 0 {
                    vm.local_undo.push(LocalUndo::GlobalScalarCell {
                        pkg: SymId::MAIN,
                        name: SymId::UNDERSCORE,
                        old_cid: prev_cid,
                        old_pos: None,
                    });
                } else if let Some(pc) = prev_cid {
                    vm.heap.release_id(pc);
                }
                vm.frames[fidx].ip = ip + 1;
            } else {
                vm.frames[fidx].ip = end_target as usize;
            }
            return true;
        }
    }

    // Case 2: `foreach my $re ((), @r) { $re = 5; }` where loop var is a lexical Move/NewCell without compiler writeback.
    let lex_target = match ops.get(ip) {
        Some(Op::Move { dst, src }) if *src == item_dst => Some((*dst, false)),
        Some(Op::NewCell { dst, init }) if *init == item_dst => Some((*dst, true)),
        _ => None,
    };
    if let Some((re_reg, is_cell)) = lex_target {
        let has_explicit_wb = (end_target as usize) >= 2
            && src_arr_reg_opt.is_some_and(|sar| {
                matches!(
                    ops.get(end_target as usize - 2),
                    Some(Op::IndexSet { target, is_hash: false, .. }) if *target == sar
                )
            });
        if !has_explicit_wb {
            if uidx == 0 {
                if vm.deleted_array_slots.contains_key(&src_arr_id) {
                    vm.has_lvalue_substr = true;
                }
            } else {
                let cur_val = if is_cell {
                    vm.reg_at(base + re_reg as usize)
                        .as_heap()
                        .map(|cid| vm.heap.cell_get(cid))
                        .unwrap_or(Value::UNDEF)
                } else {
                    vm.reg_at(base + re_reg as usize)
                };
                let orig_val = vm.reg_at(base + item_dst as usize);
                if cur_val != orig_val {
                    let prev_idx = uidx - 1;
                    let written = if let Some(HeapObj::Array(arr)) = vm.heap.get_mut(src_arr_id) {
                        if prev_idx < arr.len() {
                            let old = arr[prev_idx];
                            arr[prev_idx] = cur_val;
                            Some(old)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(old) = written {
                        if cur_val.is_heap() {
                            vm.heap.retain(cur_val);
                        }
                        if old.is_heap() {
                            vm.heap.release(old);
                        }
                        if !vm.deleted_array_slots.is_empty() {
                            if let Some(slots) = vm.deleted_array_slots.get_mut(&src_arr_id) {
                                slots.remove(&prev_idx);
                                if slots.is_empty() {
                                    vm.deleted_array_slots.remove(&src_arr_id);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

#[cold]
#[inline(never)]
fn try_jump_unwind_locals_cold(
    vm: &mut Vm,
    fidx: usize,
    fid: usize,
    ip: usize,
    target: u32,
) -> bool {
    let tgt = target as usize;
    let ops = &vm.subs[fid].ops;
    if tgt <= ip || tgt > ops.len() {
        return false;
    }
    let min_marks = vm.frames[fidx].local_marks_len;
    if vm.local_marks.len() <= min_marks {
        return false;
    }
    let mut depth: isize = 0;
    let mut net_pops: usize = 0;
    for op in &ops[ip..tgt] {
        match op {
            Op::PushLocalMark => depth += 1,
            Op::PopLocalMark => {
                if depth > 0 {
                    depth -= 1;
                } else {
                    net_pops += 1;
                }
            }
            _ => {}
        }
    }
    while net_pops > 0 && vm.local_marks.len() > min_marks {
        if let Some(mark) = vm.local_marks.pop() {
            if vm.local_undo.len() > mark {
                vm.restore_locals_to(mark);
            }
        }
        net_pops -= 1;
    }
    vm.frames[fidx].ip = tgt;
    true
}

#[cold]
#[inline(never)]
fn should_warn_uninit_num_cmp_cold(vm: &Vm, fidx: usize) -> bool {
    if vm.get_global_scalar(SymId::MAIN, SymId::WARNING_FLAG).is_truthy(&vm.heap) {
        return true;
    }
    if (vm.frame_at(fidx).warnings_mask & warn_flags::UNINITIALIZED) == 0 {
        return false;
    }
    // `$^W` is false (e.g. `local $^W = 0;` under `-w`), yet `warnings_mask` still has
    // `UNINITIALIZED` from `-w` compile-time initialization. Only warn if lexical
    // `use warnings` actually emitted `Op::SetWarnings` enabling `UNINITIALIZED` in the
    // current sub's file (or an enclosing eval caller's file).
    let mut cur = fidx;
    loop {
        let cfid = vm.frames[cur].func_id as usize;
        let sub = &vm.subs[cfid];
        let file = sub.file;
        let has_lex_warn = vm.subs.iter().any(|s| {
            s.file == file
                && s.ops.iter().any(|o| {
                    matches!(o, Op::SetWarnings { mask } if (*mask & warn_flags::UNINITIALIZED) != 0)
                })
        });
        if has_lex_warn {
            return true;
        }
        if !sub.is_eval || cur == 0 {
            break;
        }
        cur -= 1;
    }
    false
}

#[inline(never)]
fn try_num_eq_suppress_uninit_cold(
    vm: &mut Vm,
    fidx: usize,
    base: usize,
    dst: Reg,
    a: Reg,
    b: Reg,
) -> bool {
    let va = vm.reg_at(base + a as usize);
    let vb = vm.reg_at(base + b as usize);
    if !va.is_undef() && !vb.is_undef() {
        return false;
    }
    if !vm.overloads.is_empty() && (va.is_heap() || vb.is_heap()) {
        return false;
    }
    if should_warn_uninit_num_cmp_cold(vm, fidx) {
        return false;
    }
    let eq = va.to_f64(&vm.heap) == vb.to_f64(&vm.heap);
    vm.set_reg_owned(base, dst, if eq { Value::ONE } else { Value::FALSE });
    true
}

#[cold]
#[inline(never)]
fn maybe_warn_uninit_num_cmp_cold(
    vm: &mut Vm,
    fidx: usize,
    fid: usize,
    ip: usize,
    base: usize,
    a: Reg,
    b: Reg,
    op: Op,
) -> VmResult<()> {
    let va = vm.reg_at(base + a as usize);
    let vb = vm.reg_at(base + b as usize);
    if !va.is_undef() && !vb.is_undef() {
        return Ok(());
    }
    if !should_warn_uninit_num_cmp_cold(vm, fidx) {
        return Ok(());
    }
    let op_desc = match op {
        Op::NumNe { .. } | Op::JumpUnlessNumCmp { cmp: 5, .. } => "numeric ne (!=)",
        _ => "numeric eq (==)",
    };
    let cur_ip = ip.saturating_sub(1);
    for (reg, val) in [(a, va), (b, vb)] {
        if !val.is_undef() {
            continue;
        }
        let mut var_desc = String::new();
        let ops = &vm.subs[fid].ops;
        let scan_lo = cur_ip.saturating_sub(4);
        for k in (scan_lo..cur_ip).rev() {
            match ops[k] {
                Op::LoadGlobal { dst, sigil: GlobalSigil::Scalar, name, .. } if dst == reg => {
                    var_desc = format!("${} ", vm.interner.resolve(name));
                    break;
                }
                Op::LoadCell { dst, cell } if dst == reg => {
                    if let Some(n) = vm.subs[fid]
                        .local_var_names
                        .as_deref()
                        .and_then(|v| v.iter().rev().find(|(r, _)| *r == cell))
                        .map(|(_, n)| n.as_str())
                    {
                        var_desc = format!("${} ", n);
                    }
                    break;
                }
                _ => {}
            }
        }
        if var_desc.is_empty() {
            if let Some(n) = vm.subs[fid]
                .local_var_names
                .as_deref()
                .and_then(|v| v.iter().rev().find(|(r, _)| *r == reg))
                .map(|(_, n)| n.as_str())
            {
                var_desc = format!("${} ", n);
            }
        }
        let msg = format!(
            "Use of uninitialized value {}in {} at {} line {}.\n",
            var_desc,
            op_desc,
            vm.current_file(),
            vm.current_line()
        );
        vm.emit_runtime_warning(msg)?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn try_slice_to_list_call_lvalues_cold(
    vm: &mut Vm,
    fidx: usize,
    fid: usize,
    ip: usize,
    base: usize,
    target: Reg,
    is_hash: bool,
) -> bool {
    if !matches!(
        vm.subs[fid].ops.get(ip),
        Some(
            Op::CallNamed { .. }
                | Op::CallValue { .. }
                | Op::CallMethod { .. }
                | Op::CallMethodDyn { .. }
        )
    ) {
        return false;
    }
    let v = vm.reg_at(base + target as usize);
    if !vm.overloads.is_empty() && vm.is_overloaded(v) {
        return false;
    }
    let Some(id) = v.as_ref_target(&vm.heap).or_else(|| v.as_heap()) else {
        return false;
    };
    if is_hash {
        if !vm.tied_hashes.is_empty() && vm.tied_hashes.get_live(id, &vm.heap).is_some() {
            return false;
        }
    } else if !vm.tied_arrays.is_empty() && vm.tied_arrays.get_live(id, &vm.heap).is_some() {
        return false;
    }
    if !is_hash && vm.frames[fidx].args_id == Some(id) {
        return false;
    }
    if is_hash {
        if !matches!(vm.heap.get(id), Some(HeapObj::Hash(_))) {
            return false;
        }
    } else if !matches!(vm.heap.get(id), Some(HeapObj::Array(_))) {
        return false;
    }
    let indices = std::mem::take(&mut vm.list_buf);
    vm.has_lvalue_substr = true;
    vm.list_buf.reserve(indices.len());
    if is_hash {
        for kv in indices {
            vm.heap.retain_id(id);
            let eid = vm.heap.alloc(HeapObj::LvalueElem {
                container: id,
                key: kv,
                is_hash: true,
            });
            vm.list_buf.push(Value::from_heap(eid));
        }
    } else {
        let is_dirty_caret = id == vm.capture_arr_id && vm.caret_capture_dirty;
        let alen = if is_dirty_caret {
            vm.caret_capture_len() as i64
        } else {
            match vm.heap.get(id) {
                Some(HeapObj::Array(a)) => a.len() as i64,
                _ => 0,
            }
        };
        for kv in indices {
            let mut idx = kv.to_i64(&vm.heap);
            if idx < 0 {
                idx += alen;
            }
            if kv.is_heap() {
                vm.heap.release(kv);
            }
            let existing_lv = if !is_dirty_caret && idx >= 0 && idx < alen {
                match vm.heap.get(id) {
                    Some(HeapObj::Array(a)) => {
                        let ev = a[idx as usize];
                        if ev.as_heap().is_some_and(|eid| {
                            matches!(
                                vm.heap.get(eid),
                                Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
                            )
                        }) {
                            Some(ev)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            } else {
                None
            };
            if let Some(ev) = existing_lv {
                vm.heap.retain(ev);
                vm.list_buf.push(ev);
            } else {
                vm.heap.retain_id(id);
                let eid = vm.heap.alloc(HeapObj::LvalueElem {
                    container: id,
                    key: Value::from_i48_unchecked(idx),
                    is_hash: false,
                });
                vm.list_buf.push(Value::from_heap(eid));
            }
        }
    }
    true
}

#[cold]
#[inline(never)]
fn try_array_to_list_tied_scalars_cold(
    vm: &mut Vm,
    fid: usize,
    ip: usize,
    base: usize,
    arr: Reg,
) -> VmResult<bool> {
    if !vm.overloads.is_empty() || !vm.tied_arrays.is_empty() {
        return Ok(false);
    }
    if let Some(Op::CallBuiltin { id, .. }) = vm.subs[fid].ops.get(ip) {
        if let Some(bid) = BuiltinId::from_u16(*id) {
            if matches!(
                bid,
                BuiltinId::Tie
                    | BuiltinId::Untie
                    | BuiltinId::Tied
                    | BuiltinId::Dbmopen
                    | BuiltinId::Dbmclose
                    | BuiltinId::Open
                    | BuiltinId::Opendir
                    | BuiltinId::Sysopen
                    | BuiltinId::Socket
                    | BuiltinId::Accept
                    | BuiltinId::Pipe
                    | BuiltinId::Socketpair
                    | BuiltinId::Read
                    | BuiltinId::Sysread
                    | BuiltinId::Recv
                    | BuiltinId::Shmread
                    | BuiltinId::Msgrcv
                    | BuiltinId::Ioctl
                    | BuiltinId::Fcntl
                    | BuiltinId::Shmctl
                    | BuiltinId::Msgctl
                    | BuiltinId::Semctl
                    | BuiltinId::Substr
                    | BuiltinId::Pos
                    | BuiltinId::Vec
                    | BuiltinId::Chomp
                    | BuiltinId::Chop
                    | BuiltinId::Push
                    | BuiltinId::Pop
                    | BuiltinId::Shift
                    | BuiltinId::Unshift
                    | BuiltinId::Splice
                    | BuiltinId::Keys
                    | BuiltinId::Values
                    | BuiltinId::Each
            ) {
                return Ok(false);
            }
        }
    }
    let v = vm.reg_at(base + arr as usize);
    let Some(id) = v.as_ref_target(&vm.heap).or_else(|| v.as_heap()) else {
        return Ok(false);
    };
    let items: Vec<Value> = match vm.heap.get(id) {
        Some(HeapObj::Array(a)) => {
            let has_tied_or_lv = a.iter().any(|x| {
                x.as_heap().is_some_and(|eid| match vm.heap.get(eid) {
                    Some(HeapObj::ScalarCell(_)) => vm.tied_scalars.get_live(eid, &vm.heap).is_some(),
                    Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }) => true,
                    _ => false,
                })
            });
            if !has_tied_or_lv {
                return Ok(false);
            }
            a.clone()
        }
        _ => return Ok(false),
    };
    vm.list_buf.reserve(items.len());
    for x in items {
        let should_deref = x.as_heap().is_some_and(|eid| match vm.heap.get(eid) {
            Some(HeapObj::ScalarCell(_)) => vm.tied_scalars.get_live(eid, &vm.heap).is_some(),
            Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }) => true,
            _ => false,
        });
        if should_deref {
            let dv = vm.deref_lvalue_owned(x)?;
            vm.list_buf.push(dv);
        } else {
            if x.is_heap() {
                vm.heap.retain(x);
            }
            vm.list_buf.push(x);
        }
    }
    Ok(true)
}

#[cold]
#[inline(never)]
fn push_canonical_elem_ref_cold(
    vm: &mut Vm,
    base: usize,
    target: Reg,
    key: Reg,
    is_hash: bool,
) -> bool {
    let tv = vm.reg_at(base + target as usize);
    if tv.is_undef() || key == Reg::MAX {
        return false;
    }
    let Some(cid) = tv.as_ref_target(&vm.heap).or_else(|| tv.as_heap()) else {
        return false;
    };
    if is_hash {
        if !matches!(vm.heap.get(cid), Some(HeapObj::Hash(_))) {
            return false;
        }
    } else if !matches!(vm.heap.get(cid), Some(HeapObj::Array(_))) {
        return false;
    }
    let kv = vm.reg_at(base + key as usize);
    if !is_hash {
        let mut idx = kv.to_i64(&vm.heap);
        let elem_opt = match vm.heap.get(cid) {
            Some(HeapObj::Array(arr)) => {
                if idx < 0 {
                    idx += arr.len() as i64;
                }
                if idx >= 0 {
                    arr.get(idx as usize).copied()
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(ev) = elem_opt {
            if let Some(eid) = ev.as_heap() {
                if matches!(
                    vm.heap.get(eid),
                    Some(
                        HeapObj::ScalarCell(_)
                            | HeapObj::LvalueElem { .. }
                            | HeapObj::LvalueSubstr { .. }
                    )
                ) {
                    vm.heap.retain(ev);
                    vm.list_buf.push(ev);
                    return true;
                }
            }
        }
    }
    let gen = vm.heap.gen_of(cid);
    let (khash, key_str_owned, norm_idx) = if is_hash {
        let ks = kv.to_perl_string(&vm.heap, &vm.interner).into_owned();
        let mut h: u64 = 0xcbf29ce484222325;
        for &b in ks.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        (h, Some(ks), 0i64)
    } else {
        let mut idx = kv.to_i64(&vm.heap);
        if idx < 0 {
            if let Some(HeapObj::Array(arr)) = vm.heap.get(cid) {
                idx += arr.len() as i64;
            }
        }
        (idx as u64, None, idx)
    };
    if let Some(&(existing, existing_gen)) = vm.elem_ref_cells.get(&(cid, gen, khash)) {
        let valid = vm.heap.gen_of(existing) == existing_gen
            && match vm.heap.get(existing) {
                Some(HeapObj::LvalueElem {
                    container,
                    key: ekey,
                    is_hash: eh,
                }) if *container == cid && *eh == is_hash => {
                    if is_hash {
                        key_str_owned.as_deref().is_some_and(|ks| {
                            ekey.to_perl_string(&vm.heap, &vm.interner).as_ref() == ks
                        })
                    } else {
                        let mut kidx = ekey.to_i64(&vm.heap);
                        if kidx < 0 {
                            if let Some(HeapObj::Array(arr)) = vm.heap.get(cid) {
                                kidx += arr.len() as i64;
                            }
                        }
                        kidx == norm_idx
                    }
                }
                _ => false,
            };
        if valid {
            vm.heap.retain_id(existing);
            vm.list_buf.push(Value::from_heap(existing));
            return true;
        }
        vm.elem_ref_cells.remove(&(cid, gen, khash));
    }
    vm.heap.retain_id(cid);
    if kv.is_heap() {
        vm.heap.retain(kv);
    }
    let lv = vm.heap.alloc(HeapObj::LvalueElem {
        container: cid,
        key: kv,
        is_hash,
    });
    let lv_gen = vm.heap.gen_of(lv);
    vm.elem_ref_cells.insert((cid, gen, khash), (lv, lv_gen));
    vm.list_buf.push(Value::from_heap(lv));
    true
}

#[cold]
#[inline(never)]
fn pre_print_tied_underscore_cold(vm: &mut Vm) -> VmResult<()> {
    if vm.tied_scalars.get_live(vm.underscore_cell, &vm.heap).is_some() {
        let v = vm.read_cell_maybe_tied(vm.underscore_cell)?;
        vm.list_buf.push(v);
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum SubstTargetLoc {
    None,
    Cell(GcId),
    Global(SymId, SymId),
    Reg(usize),
}

struct SubstEvalFrame {
    target_loc: SubstTargetLoc,
    eval_frame_depth: usize,
    pat_tainted: bool,
    captures_tainted: bool,
    eval_ret_tainted: bool,
}

const KEY_SUBST_EVAL_STACK: &str = "vm_hot::subst_eval_stack";
const KEY_OVERLOAD_RET_STACK: &str = "vm_hot::overload_ret_stack";
const KEY_PRE_SLOW_STACK: &str = "vm_hot::pre_slow_stack";

enum PreSlowCtx {
    IndexDelete { dst: Reg },
    TaintDst(Reg),
    TaintQr(Reg),
    TaintArrayElems(Reg),
    TaintOverloadDst { dst: Reg, input_tainted: bool, prev_ov: bool },
    EnvStore { key: String, val_reg: Reg },
    LoadCapture { dst: Reg },
    MatchOp {
        dst: Reg,
        negated: bool,
        ctx: Context,
        captures_tainted: bool,
    },
    SubstOp {
        dst: Reg,
        target_out: Reg,
        negated: bool,
        non_destructive: bool,
        is_global: bool,
        pat_tainted: bool,
        str_tainted: bool,
        repl_tainted: bool,
        captures_tainted: bool,
        prev_caps_tainted: bool,
        pushed_eval: bool,
        pushed_ov: bool,
        orig_len: usize,
        orig_hash: u64,
    },
}

#[inline(never)]
fn push_pre_slow_ctx(vm: &mut Vm, ctx: PreSlowCtx) -> bool {
    vm.ext_state_mut::<Vec<PreSlowCtx>>(KEY_PRE_SLOW_STACK).push(ctx);
    true
}

#[cold]
#[inline(never)]
fn check_qx_env_taint_cold(vm: &mut Vm, cmd_v: Value) -> VmResult<()> {
    vm.seed_taint_env_if_needed();
    vm.check_taint_env_alias()?;
    let env_id = vm.get_global_hash(SymId::MAIN, SymId::ENV);
    let mut insecure_env: Option<String> = None;
    if let Some(HeapObj::Hash(m)) = vm.heap.get(env_id) {
        if let Some(raw_pv) = m.get_str("PATH") {
            let pv = raw_pv.deref_cell(&vm.heap);
            if pv.is_defined(&vm.heap) {
                if vm.is_value_tainted(raw_pv) || vm.is_value_tainted(pv) {
                    insecure_env = Some("$ENV{PATH}".to_owned());
                } else {
                    let ps = pv.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    if !ps.is_empty() {
                        let sep = if cfg!(windows) { ';' } else { ':' };
                        for seg in ps.split(sep) {
                            let is_abs = if cfg!(windows) {
                                std::path::Path::new(seg).is_absolute()
                            } else {
                                seg.starts_with('/')
                            };
                            if seg.is_empty() || !is_abs {
                                insecure_env = Some("$ENV{PATH}".to_owned());
                                break;
                            }
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                if let Ok(md) = vm.sysops.metadata(Path::new(seg)) {
                                    if (md.permissions().mode() & 0o002) != 0 {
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
                    if v.is_defined(&vm.heap) && (vm.is_value_tainted(raw_v) || vm.is_value_tainted(v)) {
                        insecure_env = Some(format!("$ENV{{{}}}", var));
                        break;
                    }
                }
            }
        }
        if insecure_env.is_none() {
            if let Some(raw_v) = m.get_str("TERM") {
                let v = raw_v.deref_cell(&vm.heap);
                if v.is_defined(&vm.heap) && (vm.is_value_tainted(raw_v) || vm.is_value_tainted(v)) {
                    let ts = v.to_perl_string(&vm.heap, &vm.interner);
                    if ts.bytes().any(|b| {
                        !matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'+' | b'.' | b'/')
                    }) {
                        insecure_env = Some("$ENV{TERM}".to_owned());
                    }
                }
            }
        }
    }
    if let Some(bad) = insecure_env {
        vm.check_taint_op(&bad)?;
    }
    if vm.is_value_tainted(cmd_v) {
        vm.check_taint_op("dependency in ``")?;
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn vm_in_re_taint_cold(vm: &Vm, fidx: usize) -> bool {
    let Some(f) = vm.frames.get(fidx) else {
        return false;
    };
    let Some(sub) = vm.subs.get(f.func_id as usize) else {
        return false;
    };
    let cur_pc = f.ip.saturating_sub(1) as u32;
    let Some(slot) = sub
        .hint_ranges
        .iter()
        .rev()
        .find(|&&(pc, _)| pc <= cur_pc)
        .map(|&(_, s)| s)
    else {
        return false;
    };
    vm.hint_snapshots
        .get(slot as usize)
        .is_some_and(|(bits, _)| (*bits & 0x0010_0000) != 0)
}

#[cold]
#[inline(never)]
fn is_pattern_val_tainted_cold(vm: &Vm, v: Value) -> bool {
    if vm.is_value_tainted(v) {
        return true;
    }
    if let Some(tid) = v.as_ref_target(&vm.heap) {
        if vm.heap.is_tainted(tid) {
            return true;
        }
    }
    false
}

#[cold]
#[inline(never)]
fn find_subst_target_loc_cold(vm: &Vm, fid: usize, ip: usize, base: usize, target: Reg) -> SubstTargetLoc {
    let cur_ip = ip.saturating_sub(1);
    let ops = &vm.subs[fid].ops;
    let scan_lo = cur_ip.saturating_sub(8);
    for k in (scan_lo..cur_ip).rev() {
        match ops[k] {
            Op::LoadCell { dst, cell } if dst == target => {
                if let Some(cid) = vm.reg_at(base + cell as usize).as_heap() {
                    return SubstTargetLoc::Cell(cid);
                }
            }
            Op::LoadUpval { dst, idx } if dst == target => {
                if let Some(f) = vm.frames.last() {
                    if let Some(&cid) = f.upvalues.get(idx as usize) {
                        return SubstTargetLoc::Cell(cid);
                    }
                }
            }
            Op::LoadGlobal { dst, sigil: GlobalSigil::Scalar, pkg, name } if dst == target => {
                return SubstTargetLoc::Global(pkg, name);
            }
            _ => {}
        }
    }
    SubstTargetLoc::Reg(base + target as usize)
}

#[cold]
#[inline(never)]
fn taint_subst_target_loc_cold(vm: &mut Vm, loc: SubstTargetLoc) {
    match loc {
        SubstTargetLoc::None => {}
        SubstTargetLoc::Cell(cid) => {
            if !vm.is_readonly(cid) {
                let cur = vm.heap.cell_get(cid);
                if !cur.is_undef() && !vm.is_value_tainted(cur) {
                    let tv = vm.taint_value(cur);
                    vm.heap.cell_set(cid, tv);
                    if tv.is_heap() {
                        vm.heap.release(tv);
                    }
                }
            }
        }
        SubstTargetLoc::Global(pkg, name) => {
            let cur = vm.get_global_scalar(pkg, name);
            if !cur.is_undef() && !vm.is_value_tainted(cur) {
                let tv = vm.taint_value(cur);
                vm.set_global_scalar(pkg, name, tv);
                if tv.is_heap() {
                    vm.heap.release(tv);
                }
            }
        }
        SubstTargetLoc::Reg(abs_r) => {
            if abs_r < vm.regs.len() {
                let cur = vm.regs[abs_r];
                if !cur.is_undef() && !vm.is_value_tainted(cur) {
                    let tv = vm.taint_value(cur);
                    let old = vm.regs[abs_r];
                    vm.regs[abs_r] = tv;
                    if old.is_heap() {
                        vm.heap.release(old);
                    }
                }
            }
        }
    }
}

#[cold]
#[inline(never)]
fn taint_match_vars_cold(vm: &mut Vm) {
    vm.taint_all_match_vars_cold();
}

#[cold]
#[inline(never)]
fn quick_str_sig(vm: &Vm, v: Value) -> (usize, u64) {
    let s = v.to_perl_string(&vm.heap, &vm.interner);
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    (s.len(), h)
}

#[inline(never)]
fn pre_slow_op_cold(
    vm: &mut Vm,
    fidx: usize,
    fid: usize,
    ip: usize,
    base: usize,
    op: Op,
    skip_slow: &mut bool,
) -> VmResult<bool> {
    match op {
        Op::JumpUnlessNumCmp { cmp: 4 | 5, a, b, .. } | Op::NumNe { a, b, .. } => {
            maybe_warn_uninit_num_cmp_cold(vm, fidx, fid, ip, base, a, b, op)?;
        }
        Op::NumEq { dst, a, b } => {
            if try_num_eq_suppress_uninit_cold(vm, fidx, base, dst, a, b) {
                *skip_slow = true;
                return Ok(false);
            }
        }
        Op::ArrayToList { arr } if !vm.tied_scalars.is_empty() => {
            if try_array_to_list_tied_scalars_cold(vm, fid, ip, base, arr)? {
                *skip_slow = true;
                return Ok(false);
            }
        }
        Op::PushLvalueElem { target, key, is_hash, for_sub_call: false }
            if matches!(vm.subs[fid].ops.get(ip), Some(Op::PopListRaw { .. })) =>
        {
            if push_canonical_elem_ref_cold(vm, base, target, key, is_hash) {
                *skip_slow = true;
                return Ok(false);
            }
        }
        Op::LoadGlobal { dst, sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: SymId::UNDERSCORE }
            if !vm.tied_scalars.is_empty()
                && matches!(
                    vm.subs[fid].ops.get(ip),
                    Some(Op::SaveLocalGlobal {
                        sigil: GlobalSigil::Scalar,
                        pkg: SymId::MAIN,
                        name: SymId::UNDERSCORE,
                    })
                )
                && vm.tied_scalars.get_live(vm.underscore_cell, &vm.heap).is_some() =>
        {
            vm.set_reg_owned(base, dst, Value::UNDEF);
            *skip_slow = true;
            return Ok(false);
        }
        Op::StoreGlobal { sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: SymId::UNDERSCORE, src }
            if matches!(vm.subs[fid].ops.get(ip), Some(Op::ClearReg { reg }) if *reg == src)
                && ip >= 2
                && matches!(
                    vm.subs[fid].ops.get(ip - 2),
                    Some(Op::Jump { target }) if (*target as usize) < ip - 1
                ) =>
        {
            let floor = vm
                .local_marks
                .last()
                .copied()
                .unwrap_or(0)
                .max(vm.frames[fidx].local_undo_mark);
            if vm.local_undo.len() > floor
                && matches!(
                    vm.local_undo.last(),
                    Some(LocalUndo::GlobalScalarCell {
                        pkg: SymId::MAIN,
                        name: SymId::UNDERSCORE,
                        ..
                    })
                )
            {
                vm.restore_locals_to(vm.local_undo.len() - 1);
                *skip_slow = true;
                return Ok(false);
            }
        }
        Op::IndexDelete { dst, .. } => {
            return Ok(push_pre_slow_ctx(vm, PreSlowCtx::IndexDelete { dst }));
        }
        Op::Return { src, has_val: true, from_list: false } => {
            let v = vm.reg_at(base + src as usize);
            if !vm.frames[fidx].expect_lvalue {
                if let Some(vid) = v.as_heap() {
                    if matches!(
                        vm.heap.get(vid),
                        Some(
                            HeapObj::ScalarCell(_)
                                | HeapObj::LvalueElem { .. }
                                | HeapObj::LvalueSubstr { .. }
                        )
                    ) {
                        let copied = vm.deref_lvalue_owned(v)?;
                        vm.set_reg_owned(base, src, copied);
                    }
                }
            }
            if vm.taint_mode != 0 {
                let rv = vm.reg_at(base + src as usize);
                let ret_tainted = vm.is_value_tainted(rv);
                if ret_tainted {
                    if let Some(top) = vm
                        .ext_state_mut::<Vec<bool>>(KEY_OVERLOAD_RET_STACK)
                        .last_mut()
                    {
                        *top = true;
                    }
                }
                let cur_depth = vm.frames.len();
                let mut restore_caps: Option<bool> = None;
                let taint_loc = {
                    let st = vm.ext_state_mut::<Vec<SubstEvalFrame>>(KEY_SUBST_EVAL_STACK);
                    if let Some(top) = st.last_mut() {
                        if cur_depth == top.eval_frame_depth + 1 {
                            restore_caps = Some(top.captures_tainted);
                            if ret_tainted {
                                top.eval_ret_tainted = true;
                            }
                            if ret_tainted || top.pat_tainted {
                                Some(top.target_loc)
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(ct) = restore_caps {
                    vm.last_captures_tainted = ct;
                }
                if let Some(loc) = taint_loc {
                    taint_subst_target_loc_cold(vm, loc);
                }
            }
        }
        _ => {}
    }

    if vm.taint_mode == 0 {
        return Ok(false);
    }

    match op {
        Op::Qx { cmd_reg, .. } => {
            let cv = vm.reg_at(base + cmd_reg as usize);
            check_qx_env_taint_cold(vm, cv)?;
        }
        Op::EvalString { src, .. } => {
            let sv = vm.reg_at(base + src as usize);
            if vm.is_value_tainted(sv) {
                vm.check_taint_op("dependency in eval")?;
            }
        }
        Op::SplitLitToArray { dst_arr, src_str, .. }
        | Op::SplitSpaceToArray { dst_arr, src_str } => {
            if vm.is_value_tainted(vm.reg_at(base + src_str as usize)) {
                return Ok(push_pre_slow_ctx(vm, PreSlowCtx::TaintArrayElems(dst_arr)));
            }
        }
        Op::MakeQrDyn { dst, pat_reg, .. } => {
            if is_pattern_val_tainted_cold(vm, vm.reg_at(base + pat_reg as usize)) {
                return Ok(push_pre_slow_ctx(vm, PreSlowCtx::TaintQr(dst)));
            }
        }
        Op::Concat { dst, .. }
        | Op::ConcatConst { dst, .. }
        | Op::ConcatRange { dst, .. }
        | Op::AppendStr { dst, .. }
        | Op::AppendConcatRange { dst, .. }
        | Op::Add { dst, .. }
        | Op::AddNoWarnLhs { dst, .. }
        | Op::Sub { dst, .. }
        | Op::Mul { dst, .. }
        | Op::Div { dst, .. }
        | Op::Mod { dst, .. }
        | Op::AddInt { dst, .. }
        | Op::SubInt { dst, .. }
        | Op::MulInt { dst, .. }
        | Op::DivInt { dst, .. }
        | Op::ModInt { dst, .. }
        | Op::ConcatBytes { dst, .. }
        | Op::Pow { dst, .. }
        | Op::Shl { dst, .. }
        | Op::Shr { dst, .. }
        | Op::BitAnd { dst, .. }
        | Op::BitOr { dst, .. }
        | Op::BitXor { dst, .. }
        | Op::BitAndInt { dst, .. }
        | Op::BitOrInt { dst, .. }
        | Op::BitXorInt { dst, .. }
        | Op::BitAndNum { dst, .. }
        | Op::BitOrNum { dst, .. }
        | Op::BitXorNum { dst, .. }
        | Op::StrBitAnd { dst, .. }
        | Op::StrBitOr { dst, .. }
        | Op::StrBitXor { dst, .. }
        | Op::AddImm { dst, .. }
        | Op::ModImm { dst, .. }
        | Op::Neg { dst, .. }
        | Op::NegInt { dst, .. }
        | Op::Pos { dst, .. }
        | Op::BitNot { dst, .. }
        | Op::BitNotInt { dst, .. }
        | Op::BitNotNum { dst, .. }
        | Op::StrBitNot { dst, .. }
        | Op::FileTest { dst, .. }
        | Op::Repeat { dst, .. }
        | Op::StrCmp { dst, .. }
        | Op::NumCmp { dst, .. }
        | Op::IntCmp { dst, kind: 6, .. }
        | Op::Inc { reg: dst }
        | Op::Dec { reg: dst }
        | Op::ForIntStep { idx: dst, .. }
            if !vm.overloads.is_empty() =>
        {
            let input_tainted = taint_op_dst_if_inputs_tainted_cold(vm, base, op).is_some();
            let prev_ov = std::mem::replace(&mut vm.overload_taint_seen, false);
            vm.ext_state_mut::<Vec<bool>>(KEY_OVERLOAD_RET_STACK).push(false);
            return Ok(push_pre_slow_ctx(
                vm,
                PreSlowCtx::TaintOverloadDst { dst, input_tainted, prev_ov },
            ));
        }
        Op::HashSetConst { target, key_idx, val } => {
            let tv = vm.reg_at(base + target as usize);
            let tid = tv.as_ref_target(&vm.heap).or_else(|| tv.as_heap());
            if tid == Some(vm.env_hash_id) {
                let vv = vm.reg_at(base + val as usize);
                if vm.is_value_tainted(vv) {
                    let key = vm.subs[fid].const_strs[key_idx as usize].clone();
                    return Ok(push_pre_slow_ctx(vm, PreSlowCtx::EnvStore { key, val_reg: val }));
                }
            }
        }
        Op::IndexSet { target, key, val, is_hash: true } => {
            let tv = vm.reg_at(base + target as usize);
            let tid = tv.as_ref_target(&vm.heap).or_else(|| tv.as_heap());
            if tid == Some(vm.env_hash_id) {
                let vv = vm.reg_at(base + val as usize);
                if vm.is_value_tainted(vv) {
                    let kv = vm.reg_at(base + key as usize);
                    let ks = kv.to_perl_string(&vm.heap, &vm.interner).into_owned();
                    return Ok(push_pre_slow_ctx(vm, PreSlowCtx::EnvStore { key: ks, val_reg: val }));
                }
            }
        }
        Op::LoadCapture { dst, .. } => {
            return Ok(push_pre_slow_ctx(vm, PreSlowCtx::LoadCapture { dst }));
        }
        Op::MatchRegex { dst, target, negated, ctx, .. } => {
            let in_re_taint = vm_in_re_taint_cold(vm, fidx);
            let in_locale = vm.cur_use_locale();
            let str_tainted = vm.is_value_tainted(vm.reg_at(base + target as usize));
            let captures_tainted = in_locale || (in_re_taint && str_tainted);
            return Ok(push_pre_slow_ctx(
                vm,
                PreSlowCtx::MatchOp {
                    dst,
                    negated,
                    ctx,
                    captures_tainted,
                },
            ));
        }
        Op::MatchRegexDyn { dst, target, pat_reg, negated, ctx, .. } => {
            let in_re_taint = vm_in_re_taint_cold(vm, fidx);
            let in_locale = vm.cur_use_locale();
            let pat_tainted = in_locale || is_pattern_val_tainted_cold(vm, vm.reg_at(base + pat_reg as usize));
            let str_tainted = vm.is_value_tainted(vm.reg_at(base + target as usize));
            let captures_tainted = pat_tainted || (in_re_taint && str_tainted);
            return Ok(push_pre_slow_ctx(
                vm,
                PreSlowCtx::MatchOp {
                    dst,
                    negated,
                    ctx,
                    captures_tainted,
                },
            ));
        }
        Op::SubstRegex { dst, target_out, target, rx_idx, repl_reg, negated, non_destructive } => {
            let in_re_taint = vm_in_re_taint_cold(vm, fidx);
            let in_locale = vm.cur_use_locale();
            let is_global = vm.subs[fid]
                .regex_specs
                .get(rx_idx as usize)
                .is_some_and(|(_, fl)| fl.contains('g'));
            let tv = vm.reg_at(base + target as usize);
            let str_tainted = vm.is_value_tainted(tv);
            let repl_tainted = vm.is_value_tainted(vm.reg_at(base + repl_reg as usize));
            let pat_tainted = in_locale;
            let captures_tainted = pat_tainted || (in_re_taint && str_tainted);
            let prev_caps_tainted = std::mem::replace(&mut vm.last_captures_tainted, captures_tainted);
            let (orig_len, orig_hash) = if non_destructive { quick_str_sig(vm, tv) } else { (0, 0) };
            let pushed_ov = !vm.overloads.is_empty();
            if pushed_ov {
                vm.ext_state_mut::<Vec<bool>>(KEY_OVERLOAD_RET_STACK).push(false);
            }
            return Ok(push_pre_slow_ctx(
                vm,
                PreSlowCtx::SubstOp {
                    dst,
                    target_out,
                    negated,
                    non_destructive,
                    is_global,
                    pat_tainted,
                    str_tainted,
                    repl_tainted,
                    captures_tainted,
                    prev_caps_tainted,
                    pushed_eval: false,
                    pushed_ov,
                    orig_len,
                    orig_hash,
                },
            ));
        }
        Op::SubstRegexDyn { dst, target_out, target, pat_reg, flags_str, repl_reg, negated, non_destructive } => {
            let in_re_taint = vm_in_re_taint_cold(vm, fidx);
            let in_locale = vm.cur_use_locale();
            let is_global = vm.subs[fid]
                .const_strs
                .get(flags_str as usize)
                .is_some_and(|fl| fl.contains('g'));
            let tv = vm.reg_at(base + target as usize);
            let str_tainted = vm.is_value_tainted(tv);
            let pat_tainted = in_locale || is_pattern_val_tainted_cold(vm, vm.reg_at(base + pat_reg as usize));
            let repl_tainted = vm.is_value_tainted(vm.reg_at(base + repl_reg as usize));
            let captures_tainted = pat_tainted || (in_re_taint && str_tainted);
            let prev_caps_tainted = std::mem::replace(&mut vm.last_captures_tainted, captures_tainted);
            let (orig_len, orig_hash) = if non_destructive { quick_str_sig(vm, tv) } else { (0, 0) };
            let pushed_ov = !vm.overloads.is_empty();
            if pushed_ov {
                vm.ext_state_mut::<Vec<bool>>(KEY_OVERLOAD_RET_STACK).push(false);
            }
            return Ok(push_pre_slow_ctx(
                vm,
                PreSlowCtx::SubstOp {
                    dst,
                    target_out,
                    negated,
                    non_destructive,
                    is_global,
                    pat_tainted,
                    str_tainted,
                    repl_tainted,
                    captures_tainted,
                    prev_caps_tainted,
                    pushed_eval: false,
                    pushed_ov,
                    orig_len,
                    orig_hash,
                },
            ));
        }
        Op::SubstRegexEval { dst, target_out, target, rx_idx, negated, non_destructive, .. } => {
            let in_re_taint = vm_in_re_taint_cold(vm, fidx);
            let in_locale = vm.cur_use_locale();
            let is_global = vm.subs[fid]
                .regex_specs
                .get(rx_idx as usize)
                .is_some_and(|(_, fl)| fl.contains('g'));
            let tv = vm.reg_at(base + target as usize);
            let str_tainted = vm.is_value_tainted(tv);
            let pat_tainted = in_locale;
            let captures_tainted = pat_tainted || (in_re_taint && str_tainted);
            let prev_caps_tainted = std::mem::replace(&mut vm.last_captures_tainted, captures_tainted);
            let (orig_len, orig_hash) = if non_destructive { quick_str_sig(vm, tv) } else { (0, 0) };
            let target_loc = if !non_destructive {
                find_subst_target_loc_cold(vm, fid, ip, base, target)
            } else {
                SubstTargetLoc::None
            };
            let eval_frame_depth = vm.frames.len();
            vm.ext_state_mut::<Vec<SubstEvalFrame>>(KEY_SUBST_EVAL_STACK)
                .push(SubstEvalFrame {
                    target_loc,
                    eval_frame_depth,
                    pat_tainted,
                    captures_tainted,
                    eval_ret_tainted: false,
                });
            return Ok(push_pre_slow_ctx(
                vm,
                PreSlowCtx::SubstOp {
                    dst,
                    target_out,
                    negated,
                    non_destructive,
                    is_global,
                    pat_tainted,
                    str_tainted,
                    repl_tainted: false,
                    captures_tainted,
                    prev_caps_tainted,
                    pushed_eval: true,
                    pushed_ov: false,
                    orig_len,
                    orig_hash,
                },
            ));
        }
        Op::SubstRegexDynEval { dst, target_out, target, pat_reg, flags_str, negated, non_destructive, .. } => {
            let in_re_taint = vm_in_re_taint_cold(vm, fidx);
            let in_locale = vm.cur_use_locale();
            let is_global = vm.subs[fid]
                .const_strs
                .get(flags_str as usize)
                .is_some_and(|fl| fl.contains('g'));
            let tv = vm.reg_at(base + target as usize);
            let str_tainted = vm.is_value_tainted(tv);
            let pat_tainted = in_locale || is_pattern_val_tainted_cold(vm, vm.reg_at(base + pat_reg as usize));
            let captures_tainted = pat_tainted || (in_re_taint && str_tainted);
            let prev_caps_tainted = std::mem::replace(&mut vm.last_captures_tainted, captures_tainted);
            let (orig_len, orig_hash) = if non_destructive { quick_str_sig(vm, tv) } else { (0, 0) };
            let target_loc = if !non_destructive {
                find_subst_target_loc_cold(vm, fid, ip, base, target)
            } else {
                SubstTargetLoc::None
            };
            let eval_frame_depth = vm.frames.len();
            vm.ext_state_mut::<Vec<SubstEvalFrame>>(KEY_SUBST_EVAL_STACK)
                .push(SubstEvalFrame {
                    target_loc,
                    eval_frame_depth,
                    pat_tainted,
                    captures_tainted,
                    eval_ret_tainted: false,
                });
            return Ok(push_pre_slow_ctx(
                vm,
                PreSlowCtx::SubstOp {
                    dst,
                    target_out,
                    negated,
                    non_destructive,
                    is_global,
                    pat_tainted,
                    str_tainted,
                    repl_tainted: false,
                    captures_tainted,
                    prev_caps_tainted,
                    pushed_eval: true,
                    pushed_ov: false,
                    orig_len,
                    orig_hash,
                },
            ));
        }
        _ => {
            if let Some(tdst) = taint_op_dst_if_inputs_tainted_cold(vm, base, op) {
                return Ok(push_pre_slow_ctx(vm, PreSlowCtx::TaintDst(tdst)));
            }
        }
    }
    Ok(false)
}

#[cold]
#[inline(never)]
fn post_slow_op_err_cold(vm: &mut Vm) {
    let Some(ctx) = vm.ext_state_mut::<Vec<PreSlowCtx>>(KEY_PRE_SLOW_STACK).pop() else {
        return;
    };
    match ctx {
        PreSlowCtx::TaintOverloadDst { prev_ov, .. } => {
            vm.overload_taint_seen = prev_ov;
            vm.ext_state_mut::<Vec<bool>>(KEY_OVERLOAD_RET_STACK).pop();
        }
        PreSlowCtx::SubstOp { prev_caps_tainted, pushed_eval, pushed_ov, .. } => {
            if pushed_eval {
                vm.ext_state_mut::<Vec<SubstEvalFrame>>(KEY_SUBST_EVAL_STACK).pop();
            }
            if pushed_ov {
                vm.ext_state_mut::<Vec<bool>>(KEY_OVERLOAD_RET_STACK).pop();
            }
            vm.last_captures_tainted = prev_caps_tainted;
        }
        _ => {}
    }
}

#[inline(never)]
fn post_slow_op_cold(
    vm: &mut Vm,
    _fidx: usize,
    fid: usize,
    ip: usize,
    base: usize,
    _op: Op,
) -> VmResult<()> {
    let Some(ctx) = vm.ext_state_mut::<Vec<PreSlowCtx>>(KEY_PRE_SLOW_STACK).pop() else {
        return Ok(());
    };
    match ctx {
        PreSlowCtx::IndexDelete { dst } => {
            let cur_ip = ip.saturating_sub(1);
            let preceded_by_make_elem_ref = cur_ip > 0
                && matches!(vm.subs[fid].ops.get(cur_ip - 1), Some(Op::MakeElemRef { .. }));
            if !preceded_by_make_elem_ref {
                let v = vm.reg_at(base + dst as usize);
                if let Some(vid) = v.as_heap() {
                    let should_copy = match vm.heap.get(vid) {
                        Some(HeapObj::ScalarCell(_)) => {
                            !vm.tied_scalars.is_empty()
                                && vm.tied_scalars.get_live(vid, &vm.heap).is_some()
                        }
                        Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. }) => true,
                        _ => false,
                    };
                    if should_copy {
                        let copied = vm.deref_lvalue_owned(v)?;
                        vm.set_reg_owned(base, dst, copied);
                    }
                }
            }
        }
        PreSlowCtx::TaintDst(tdst) => {
            apply_taint_to_reg_cold(vm, base, tdst);
        }
        PreSlowCtx::TaintQr(dst) => {
            apply_taint_to_reg_cold(vm, base, dst);
            let rv = vm.reg_at(base + dst as usize);
            if let Some(tid) = rv.as_ref_target(&vm.heap) {
                vm.heap.set_tainted(tid, true);
            }
        }
        PreSlowCtx::TaintArrayElems(dst_arr) => {
            let av = vm.reg_at(base + dst_arr as usize);
            if let Some(aid) = av.as_ref_target(&vm.heap).or_else(|| av.as_heap()) {
                let len = match vm.heap.get(aid) {
                    Some(HeapObj::Array(a)) => a.len(),
                    _ => 0,
                };
                for i in 0..len {
                    let elem = match vm.heap.get(aid) {
                        Some(HeapObj::Array(a)) => a[i],
                        _ => break,
                    };
                    if !elem.is_undef() && !vm.is_value_tainted(elem) {
                        let tv = vm.taint_value(elem);
                        let old = if let Some(HeapObj::Array(a)) = vm.heap.get_mut(aid) {
                            let o = a[i];
                            a[i] = tv;
                            Some(o)
                        } else {
                            if tv.is_heap() {
                                vm.heap.release(tv);
                            }
                            None
                        };
                        if let Some(ov) = old {
                            if ov.is_heap() {
                                vm.heap.release(ov);
                            }
                        }
                    }
                }
            }
        }
        PreSlowCtx::TaintOverloadDst { dst, input_tainted, prev_ov } => {
            let ov_tainted = vm
                .ext_state_mut::<Vec<bool>>(KEY_OVERLOAD_RET_STACK)
                .pop()
                .unwrap_or(false);
            let flag_tainted = std::mem::replace(&mut vm.overload_taint_seen, prev_ov);
            if input_tainted || ov_tainted || flag_tainted {
                apply_taint_to_reg_cold(vm, base, dst);
            }
        }
        PreSlowCtx::EnvStore { key, val_reg } => {
            let env_id = vm.env_hash_id;
            let cur_opt = match vm.heap.get(env_id) {
                Some(HeapObj::Hash(m)) => m.get_str(&key),
                _ => None,
            };
            if let Some(cur) = cur_opt {
                if !cur.is_undef() && !vm.is_value_tainted(cur) {
                    let tv = vm.taint_value(cur);
                    let old = if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(env_id) {
                        m.insert_borrowed(&key, tv)
                    } else {
                        if tv.is_heap() {
                            vm.heap.release(tv);
                        }
                        None
                    };
                    if let Some(ov) = old {
                        if ov.is_heap() {
                            vm.heap.release(ov);
                        }
                    }
                }
            }
            apply_taint_to_reg_cold(vm, base, val_reg);
        }
        PreSlowCtx::LoadCapture { dst } => {
            if vm.last_captures_tainted {
                apply_taint_to_reg_cold(vm, base, dst);
            }
        }
        PreSlowCtx::MatchOp { dst, negated, ctx: mctx, captures_tainted } => {
            let matched = if mctx == Context::List {
                !vm.list_buf.is_empty()
            } else {
                let dv = vm.reg_at(base + dst as usize);
                let truthy = dv.is_truthy(&vm.heap);
                if negated { !truthy } else { truthy }
            };
            if matched {
                let eff_captures_tainted = captures_tainted || vm.last_captures.tainted;
                vm.last_captures_tainted = eff_captures_tainted;
                if eff_captures_tainted {
                    taint_match_vars_cold(vm);
                    if mctx == Context::List {
                        let n = vm.list_buf.len();
                        for i in 0..n {
                            let item = vm.list_buf[i];
                            if !item.is_undef() && !vm.is_value_tainted(item) {
                                let tv = vm.taint_value(item);
                                vm.list_buf[i] = tv;
                                if item.is_heap() {
                                    vm.heap.release(item);
                                }
                            }
                        }
                    }
                }
            }
        }
        PreSlowCtx::SubstOp {
            dst,
            target_out,
            negated,
            non_destructive,
            is_global,
            pat_tainted,
            str_tainted,
            repl_tainted,
            captures_tainted,
            prev_caps_tainted,
            pushed_eval,
            pushed_ov,
            orig_len,
            orig_hash,
        } => {
            let eval_ret_tainted = if pushed_eval {
                vm.ext_state_mut::<Vec<SubstEvalFrame>>(KEY_SUBST_EVAL_STACK)
                    .pop()
                    .is_some_and(|f| f.eval_ret_tainted)
            } else {
                false
            };
            let ov_ret_tainted = if pushed_ov {
                vm.ext_state_mut::<Vec<bool>>(KEY_OVERLOAD_RET_STACK)
                    .pop()
                    .unwrap_or(false)
            } else {
                false
            };
            let hit = if non_destructive {
                let out_v = vm.reg_at(base + dst as usize);
                if out_v.is_undef() {
                    false
                } else {
                    quick_str_sig(vm, out_v) != (orig_len, orig_hash) || eval_ret_tainted
                }
            } else {
                let dv = vm.reg_at(base + dst as usize);
                let truthy = dv.is_truthy(&vm.heap);
                if negated { !truthy } else { truthy }
            };
            if hit {
                let eff_captures_tainted = captures_tainted || vm.last_captures.tainted;
                vm.last_captures_tainted = eff_captures_tainted;
                if eff_captures_tainted {
                    taint_match_vars_cold(vm);
                }
                let out_tainted = str_tainted || pat_tainted || repl_tainted || eval_ret_tainted || ov_ret_tainted;
                if non_destructive {
                    if out_tainted {
                        apply_taint_to_reg_cold(vm, base, dst);
                    }
                } else {
                    if out_tainted {
                        apply_taint_to_reg_cold(vm, base, target_out);
                    }
                    if is_global && (str_tainted || pat_tainted) {
                        apply_taint_to_reg_cold(vm, base, dst);
                    }
                }
            } else {
                vm.last_captures_tainted = prev_caps_tainted;
                if non_destructive && str_tainted {
                    apply_taint_to_reg_cold(vm, base, dst);
                }
            }
        }
    }
    Ok(())
}

#[cold]
#[inline(never)]
fn taint_op_dst_if_inputs_tainted_cold(vm: &Vm, base: usize, op: Op) -> Option<Reg> {
    match op {
        Op::Add { dst, a, b }
        | Op::AddNoWarnLhs { dst, a, b }
        | Op::Sub { dst, a, b }
        | Op::Mul { dst, a, b }
        | Op::Div { dst, a, b }
        | Op::Mod { dst, a, b }
        | Op::AddInt { dst, a, b }
        | Op::SubInt { dst, a, b }
        | Op::MulInt { dst, a, b }
        | Op::DivInt { dst, a, b }
        | Op::ModInt { dst, a, b }
        | Op::ConcatBytes { dst, a, b }
        | Op::Pow { dst, a, b }
        | Op::Shl { dst, a, b }
        | Op::Shr { dst, a, b }
        | Op::BitAnd { dst, a, b }
        | Op::BitOr { dst, a, b }
        | Op::BitXor { dst, a, b }
        | Op::BitAndInt { dst, a, b }
        | Op::BitOrInt { dst, a, b }
        | Op::BitXorInt { dst, a, b }
        | Op::BitAndNum { dst, a, b }
        | Op::BitOrNum { dst, a, b }
        | Op::BitXorNum { dst, a, b }
        | Op::StrBitAnd { dst, a, b }
        | Op::StrBitOr { dst, a, b }
        | Op::StrBitXor { dst, a, b }
        | Op::StrCmp { dst, a, b }
        | Op::NumCmp { dst, a, b } => {
            if vm.is_value_tainted(vm.reg_at(base + a as usize))
                || vm.is_value_tainted(vm.reg_at(base + b as usize))
            {
                Some(dst)
            } else {
                None
            }
        }
        Op::AddImm { dst, src, .. }
        | Op::ModImm { dst, src, .. }
        | Op::Neg { dst, src }
        | Op::NegInt { dst, src }
        | Op::Pos { dst, src }
        | Op::BitNot { dst, src }
        | Op::BitNotInt { dst, src }
        | Op::BitNotNum { dst, src }
        | Op::StrBitNot { dst, src }
        | Op::MakeQrDyn { dst, pat_reg: src, .. }
        | Op::FileTest { dst, operand: src, .. } => {
            if vm.is_value_tainted(vm.reg_at(base + src as usize)) {
                Some(dst)
            } else {
                None
            }
        }
        Op::Readline { dst, fh_reg, ctx }
            if ctx != Context::List && fh_reg != u16::MAX && fh_reg != u16::MAX - 1 =>
        {
            let fv = vm.reg_at(base + fh_reg as usize);
            let is_external_io = fv
                .as_ref_target(&vm.heap)
                .or_else(|| fv.as_heap())
                .and_then(|gid| match vm.heap.get(gid) {
                    Some(HeapObj::Glob(g)) => g.io.and_then(|ioid| vm.heap.get(ioid)),
                    other => other,
                })
                .is_some_and(|obj| match obj {
                    HeapObj::Io(io) => !matches!(
                        io.inner,
                        crate::gc::IoInner::InMemoryRead(_)
                            | crate::gc::IoInner::InMemoryWrite(..)
                            | crate::gc::IoInner::InMemoryRw(..)
                    ),
                    _ => false,
                });
            if is_external_io { Some(dst) } else { None }
        }
        Op::Inc { reg } | Op::Dec { reg } | Op::ForIntStep { idx: reg, .. } => {
            if vm.is_value_tainted(vm.reg_at(base + reg as usize)) {
                Some(reg)
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn apply_taint_to_reg_cold(vm: &mut Vm, base: usize, dst: Reg) {
    let rv = vm.reg_at(base + dst as usize);
    if !rv.is_undef() && !vm.is_value_tainted(rv) {
        let tv = vm.taint_value(rv);
        vm.set_reg_owned(base, dst, tv);
    }
}

#[inline(never)]
fn alloc_concat_const_str_i64(heap: &mut Heap, affix: &[u8], n: i64, is_suffix: bool) -> Value {
    let mut buf = heap.take_scratch_str();
    let mut ibuf = [0u8; 24];
    let dl = write_i64_at_ptr(n, ibuf.as_mut_ptr());
    let digits = utf8_str_or_empty(&ibuf[..dl]);
    let affix_s = utf8_str_or_empty(affix);
    buf.reserve(affix_s.len() + dl);
    if is_suffix {
        buf.push_str(digits);
        buf.push_str(affix_s);
    } else {
        buf.push_str(affix_s);
        buf.push_str(digits);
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
    if plen > 43 {
        return Value::UNDEF;
    }
    let Some(HeapObj::Hash(m)) = heap.get_mut(tid) else {
        return Value::UNDEF;
    };
    let mut sbuf = [0u8; 64];
    let total = if is_suffix {
        let dl = write_i64_at_ptr(n, sbuf.as_mut_ptr());
        sbuf[dl..dl + plen].copy_from_slice(affix);
        dl + plen
    } else {
        sbuf[..plen].copy_from_slice(affix);
        let dl = write_i64_at_ptr(n, sbuf[plen..].as_mut_ptr());
        plen + dl
    };
    let k_str = utf8_str_or_empty(&sbuf[..total]);
    m.try_inc_long_str(k_str, delta)
}

#[inline(never)]
fn fast_common_builtin<S: BuildHasher>(
    heap: &mut Heap,
    list_buf: &mut Vec<Value>,
    id: u16,
    can_fast: bool,
    warn_uninit: bool,
    readonly_ids: &HashMap<GcId, u32, S>,
    max_str_bytes: usize,
    max_arr_len: usize,
    max_heap_bytes: usize,
) -> Option<Value> {
    if id == BuiltinId::Ref as u16 {
        if list_buf.len() != 1 {
            return None;
        }
        let v = list_buf[0];
        let res = if let Some(hid) = v.as_heap() {
            match heap.get(hid) {
                Some(HeapObj::Str(_)) | Some(HeapObj::BigInt(_)) => SMALL_EMPTY,
                Some(HeapObj::Ref(t)) => {
                    let target = *t;
                    if heap.blessed(target).is_some() {
                        return None;
                    }
                    match heap.get(target) {
                        Some(HeapObj::Array(_)) => SMALL_ARRAY,
                        Some(HeapObj::Hash(_)) => SMALL_HASH,
                        Some(HeapObj::Closure { .. }) => SMALL_CODE,
                        _ => return None,
                    }
                }
                Some(HeapObj::Closure { .. }) => {
                    if heap.blessed(hid).is_some() {
                        return None;
                    }
                    SMALL_CODE
                }
                _ => return None,
            }
        } else {
            SMALL_EMPTY
        };
        list_buf.clear();
        if v.is_heap() {
            heap.release(v);
        }
        return Some(res);
    }
    if !can_fast {
        return None;
    }
    if id == BuiltinId::Sqrt as u16 {
        if list_buf.len() != 1 {
            return None;
        }
        let f = fast_as_f64(list_buf[0])?;
        if f >= 0.0 {
            list_buf.clear();
            return Some(Value::from_f64(f.sqrt()));
        }
        return None;
    }
    if id == BuiltinId::Exp as u16 {
        if list_buf.len() != 1 {
            return None;
        }
        let f = fast_as_f64(list_buf[0])?;
        list_buf.clear();
        return Some(Value::from_f64(f.exp()));
    }
    if id == BuiltinId::Log as u16 {
        if list_buf.len() != 1 {
            return None;
        }
        let f = fast_as_f64(list_buf[0])?;
        if f > 0.0 {
            list_buf.clear();
            return Some(Value::from_f64(f.ln()));
        }
        return None;
    }
    if id == BuiltinId::Cos as u16 {
        if list_buf.len() != 1 {
            return None;
        }
        let f = fast_as_f64(list_buf[0])?;
        list_buf.clear();
        return Some(Value::from_f64(f.cos()));
    }
    if id == BuiltinId::Sin as u16 {
        if list_buf.len() != 1 {
            return None;
        }
        let f = fast_as_f64(list_buf[0])?;
        list_buf.clear();
        return Some(Value::from_f64(f.sin()));
    }
    if id == BuiltinId::Abs as u16 {
        if list_buf.len() != 1 {
            return None;
        }
        let a0 = list_buf[0];
        if let Some(i) = a0.as_inline_int() {
            if let Some(ai) = i.checked_abs() {
                if ai >= INT48_MIN && ai <= INT48_MAX {
                    list_buf.clear();
                    return Some(Value::from_i48_unchecked(ai));
                }
            }
            return None;
        }
        let f = fast_as_f64(a0)?;
        let af = f.abs();
        list_buf.clear();
        if af.is_finite() && af.fract() == 0.0 && af >= INT48_MIN as f64 && af <= INT48_MAX as f64 {
            return Some(Value::from_i48_unchecked(af as i64));
        }
        return Some(Value::from_f64(af));
    }
    if id == BuiltinId::Int as u16 {
        if list_buf.len() != 1 {
            return None;
        }
        let f = fast_as_f64(list_buf[0])?;
        let t = f.trunc();
        if t.is_finite() && t >= INT48_MIN as f64 && t <= INT48_MAX as f64 {
            list_buf.clear();
            return Some(Value::from_i48_unchecked(t as i64));
        }
        return None;
    }
    if id == BuiltinId::Ord as u16 {
        if list_buf.len() != 1 {
            return None;
        }
        let a0 = list_buf[0];
        let ord_opt: Option<i64> = if let Some((b, l)) = a0.as_small_str() {
            if l == 0 {
                Some(0)
            } else if b[0] < 0x80 {
                Some(b[0] as i64)
            } else {
                None
            }
        } else if let Some(hid) = a0.as_heap() {
            match heap.get(hid) {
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
        let ov = ord_opt?;
        list_buf.clear();
        if a0.is_heap() {
            heap.release(a0);
        }
        return Some(Value::from_i48_unchecked(ov));
    }
    if id == BuiltinId::Join as u16 {
        let n = list_buf.len();
        if n == 0 {
            return None;
        }
        let sep_v = list_buf[0];
        if sep_v.is_undef() && warn_uninit {
            return None;
        }
        if n == 1 {
            if !sep_v.is_undef()
                && !sep_v.is_small_str()
                && !sep_v.is_inline_int()
                && !sep_v.as_heap().is_some_and(|sid| matches!(heap.get(sid), Some(HeapObj::Str(_))))
            {
                return None;
            }
            list_buf.clear();
            if sep_v.is_heap() {
                heap.release(sep_v);
            }
            return Some(SMALL_EMPTY);
        }
        if n == 2 {
            let item = list_buf[1];
            if item.is_undef() && warn_uninit {
                return None;
            }
            let sep_ok = sep_v.is_undef()
                || sep_v.is_small_str()
                || sep_v.is_inline_int()
                || sep_v.as_heap().is_some_and(|sid| matches!(heap.get(sid), Some(HeapObj::Str(_))));
            if !sep_ok {
                return None;
            }
            if item.is_small_str()
                || item.as_heap().is_some_and(|sid| matches!(heap.get(sid), Some(HeapObj::Str(_))))
            {
                list_buf.clear();
                if sep_v.is_heap() {
                    heap.release(sep_v);
                }
                return Some(item);
            }
            if item.is_undef() {
                list_buf.clear();
                if sep_v.is_heap() {
                    heap.release(sep_v);
                }
                return Some(SMALL_EMPTY);
            }
            if let Some(iv) = item.as_inline_int() {
                let mut ibuf = [0u8; 24];
                let il = write_i64_at_ptr(iv, ibuf.as_mut_ptr());
                let s = utf8_str_or_empty(&ibuf[..il]);
                let out_v = heap.alloc_str_val(s);
                list_buf.clear();
                if sep_v.is_heap() {
                    heap.release(sep_v);
                }
                return Some(out_v);
            }
            return None;
        }
        // General fast join for >= 2 items (pure strings / inline ints / undef when !warn_uninit)
        let mut total_bytes: usize = 0;
        let sep_len = if sep_v.is_undef() {
            0
        } else if let Some((_, l)) = sep_v.as_small_str() {
            l
        } else if let Some(sid) = sep_v.as_heap() {
            match heap.get(sid) {
                Some(HeapObj::Str(s)) => s.len(),
                _ => return None,
            }
        } else if let Some(iv) = sep_v.as_inline_int() {
            let mut ibuf = [0u8; 24];
            write_i64_at_ptr(iv, ibuf.as_mut_ptr())
        } else {
            return None;
        };
        for &v in &list_buf[1..] {
            if v.is_undef() {
                if warn_uninit {
                    return None;
                }
            } else if let Some((_, l)) = v.as_small_str() {
                total_bytes += l;
            } else if let Some(sid) = v.as_heap() {
                match heap.get(sid) {
                    Some(HeapObj::Str(s)) => total_bytes += s.len(),
                    _ => return None,
                }
            } else if v.is_inline_int() {
                total_bytes += 20;
            } else {
                return None;
            }
        }
        total_bytes = total_bytes.saturating_add(sep_len.saturating_mul(n - 2));
        if total_bytes > max_str_bytes {
            return None;
        }
        let mut out = heap.take_scratch_str();
        if out.capacity() < total_bytes && out.try_reserve(total_bytes - out.len()).is_err() {
            return None;
        }
        let mut sep_ibuf = [0u8; 24];
        let mut sep_sbuf = [0u8; 8];
        let sep_str: &str = if sep_v.is_undef() {
            ""
        } else if let Some((b, l)) = sep_v.as_small_str() {
            sep_sbuf[..l].copy_from_slice(&b[..l]);
            utf8_str_or_empty(&sep_sbuf[..l])
        } else if let Some(iv) = sep_v.as_inline_int() {
            let il = write_i64_at_ptr(iv, sep_ibuf.as_mut_ptr());
            utf8_str_or_empty(&sep_ibuf[..il])
        } else {
            match sep_v.as_heap().and_then(|id| heap.get(id)) {
                Some(HeapObj::Str(s)) => s.as_str(),
                _ => return None,
            }
        };
        let mut ibuf = [0u8; 24];
        for (idx, &v) in list_buf[1..].iter().enumerate() {
            if idx > 0 && !sep_str.is_empty() {
                out.push_str(sep_str);
            }
            if v.is_undef() {
                continue;
            } else if let Some((b, l)) = v.as_small_str() {
                out.push_str(utf8_str_or_empty(&b[..l]));
            } else if let Some(iv) = v.as_inline_int() {
                let il = write_i64_at_ptr(iv, ibuf.as_mut_ptr());
                out.push_str(utf8_str_or_empty(&ibuf[..il]));
            } else if let Some(sid) = v.as_heap() {
                if let Some(HeapObj::Str(s)) = heap.get(sid) {
                    out.push_str(s.as_str());
                }
            }
        }
        let rv = if out.len() <= 6 {
            small_str_from_bytes(out.as_bytes())
        } else {
            Value::from_heap(heap.alloc(HeapObj::Str(out)))
        };
        for a in list_buf.drain(..) {
            if a.is_heap() {
                heap.release(a);
            }
        }
        return Some(rv);
    }
    if id == BuiltinId::Vec as u16 {
        if list_buf.len() != 3 {
            return None;
        }
        let a0 = list_buf[0];
        let off_i = list_buf[1].as_inline_int()?;
        let bits_i = list_buf[2].as_inline_int()?;
        if off_i < 0 || !matches!(bits_i, 1 | 2 | 4 | 8) {
            return None;
        }
        let res = if let Some((b, l)) = a0.as_small_str() {
            let s = utf8_str_or_empty(&b[..l]);
            if s.is_ascii() || !s.chars().any(|c| c as u32 > 0xFF) {
                crate::builtins::perl_vec_get(s, off_i as usize, bits_i as usize)
            } else {
                return None;
            }
        } else if let Some(sid) = a0.as_heap() {
            match heap.get(sid) {
                Some(HeapObj::Str(s)) if s.is_ascii() || !s.chars().any(|c| c as u32 > 0xFF) => {
                    crate::builtins::perl_vec_get(s, off_i as usize, bits_i as usize)
                }
                _ => return None,
            }
        } else {
            return None;
        };
        list_buf.clear();
        if a0.is_heap() {
            heap.release(a0);
        }
        return Some(Value::from_i48_unchecked(res as i64));
    }
    if id == BuiltinId::Index as u16 {
        if list_buf.len() != 2 && list_buf.len() != 3 {
            return None;
        }
        let a0 = list_buf[0];
        let a1 = list_buf[1];
        let pos_i = if list_buf.len() == 3 {
            list_buf[2].as_inline_int()?
        } else {
            0
        };
        let pos = pos_i.max(0) as usize;
        let hay_ascii_ok = if let Some((b, l)) = a0.as_small_str() {
            b[..l].is_ascii()
        } else if let Some(sid) = a0.as_heap() {
            heap.str_is_ascii(sid) == Some(true)
        } else {
            false
        };
        if !hay_ascii_ok {
            return None;
        }
        let hay_sb;
        let hay: &str = if let Some((b, l)) = a0.as_small_str() {
            hay_sb = b;
            utf8_str_or_empty(&hay_sb[..l])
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
            utf8_str_or_empty(&ndl_sb[..l])
        } else if let Some(sid) = a1.as_heap() {
            match heap.get(sid) {
                Some(HeapObj::Str(s)) => s.as_str(),
                _ => return None,
            }
        } else {
            return None;
        };
        let bp = pos.min(hay.len());
        let res = match hay[bp..].find(needle) {
            Some(rel) => (bp + rel) as i64,
            None => -1,
        };
        list_buf.clear();
        if a0.is_heap() { heap.release(a0); }
        if a1.is_heap() { heap.release(a1); }
        return Some(Value::from_i48_unchecked(res));
    }
    if id == BuiltinId::Lc as u16 {
        if list_buf.len() != 1 {
            return None;
        }
        let a0 = list_buf[0];
        let slen = if let Some((b, l)) = a0.as_small_str() {
            if b[..l].is_ascii() { l } else { return None; }
        } else if let Some(sid) = a0.as_heap() {
            if heap.str_is_ascii(sid) == Some(true) {
                match heap.get(sid) {
                    Some(HeapObj::Str(s)) => s.len(),
                    _ => return None,
                }
            } else {
                return None;
            }
        } else {
            return None;
        };
        if slen > 256 {
            return None;
        }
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
        let out_s = utf8_str_or_empty(&buf[..slen]);
        let nv = heap.alloc_str_val(out_s);
        list_buf.clear();
        if a0.is_heap() { heap.release(a0); }
        return Some(nv);
    }
    let arg0 = list_buf[0];
    let hid = arg0.as_heap()?;
    let arr_id = match heap.get(hid) {
        Some(HeapObj::Array(_)) => hid,
        Some(HeapObj::Ref(t)) => {
            let tid = *t;
            if matches!(heap.get(tid), Some(HeapObj::Array(_))) {
                tid
            } else {
                return None;
            }
        }
        _ => return None,
    };
    if !readonly_ids.is_empty() && readonly_ids.get(&arr_id).copied() == Some(heap.slot_gen(arr_id)) {
        return None;
    }
    if id == BuiltinId::Push as u16 {
        if max_heap_bytes != 0 {
            return None;
        }
        let add_len = list_buf.len().saturating_sub(1);
        let cur_len = match heap.get(arr_id) {
            Some(HeapObj::Array(arr)) => arr.len(),
            _ => return None,
        };
        if cur_len.saturating_add(add_len) > max_arr_len {
            return None;
        }
        let len = if let Some(HeapObj::Array(arr)) = heap.get_mut(arr_id) {
            if list_buf.len() > 1 {
                arr.extend(list_buf.drain(1..));
            }
            arr.len()
        } else {
            return None;
        };
        list_buf.clear();
        heap.release(arg0);
        return Some(Value::from_i48_unchecked(len as i64));
    }
    if id == BuiltinId::Pop as u16 && list_buf.len() == 1 {
        let last_ok = match heap.get(arr_id) {
            Some(HeapObj::Array(arr)) => match arr.last() {
                None => true,
                Some(v) => match v.as_heap() {
                    None => true,
                    Some(eid) => !matches!(
                        heap.get(eid),
                        Some(HeapObj::LvalueElem { .. }) | Some(HeapObj::ScalarCell(_))
                    ),
                },
            },
            _ => return None,
        };
        if !last_ok {
            return None;
        }
        let popped = match heap.get_mut(arr_id) {
            Some(HeapObj::Array(arr)) => arr.pop().unwrap_or(Value::UNDEF),
            _ => return None,
        };
        list_buf.clear();
        heap.release(arg0);
        return Some(popped);
    }
    None
}

#[inline(never)]
fn fast_substr_2_or_3(heap: &mut Heap, list_buf: &mut Vec<Value>) -> Option<Value> {
    let a0 = list_buf[0];
    let off_i = list_buf[1].as_inline_int()?;
    let len_i = if list_buf.len() == 3 {
        list_buf[2].as_inline_int()?
    } else {
        i64::MAX
    };
    if off_i < 0 || len_i < 0 {
        return None;
    }
    let off = off_i as usize;
    let req_len = len_i as usize;
    let nv = if let Some((b, l)) = a0.as_small_str() {
        if b[..l].is_ascii() && off <= l {
            let end = off.saturating_add(req_len).min(l);
            Value::from_small_bytes(&b[off..end])?
        } else {
            return None;
        }
    } else if let Some(sid) = a0.as_heap() {
        if heap.str_is_ascii(sid) == Some(true) {
            let slice_bounds = match heap.get(sid) {
                Some(HeapObj::Str(s)) if off <= s.len() => {
                    let end = off.saturating_add(req_len).min(s.len());
                    let n = end - off;
                    if n <= 6 {
                        Some((Value::from_small_bytes(&s.as_bytes()[off..end]), 0, 0))
                    } else {
                        Some((None, off, end))
                    }
                }
                _ => None,
            };
            match slice_bounds {
                Some((Some(sv), _, _)) => sv,
                Some((None, start, end)) => {
                    let owned = match heap.get(sid) {
                        Some(HeapObj::Str(s)) => s[start..end].to_string(),
                        _ => unreachable!(),
                    };
                    heap.alloc_str(owned)
                }
                None => return None,
            }
        } else {
            return None;
        }
    } else {
        return None;
    };
    list_buf.clear();
    if a0.is_heap() {
        heap.release(a0);
    }
    Some(nv)
}

#[inline(never)]
fn fast_concat_const_str(
    heap: &mut Heap,
    affix: &[u8],
    vb: Value,
    is_suffix: bool,
    max_str_bytes: usize,
) -> Option<Value> {
    let mut sbuf = [0u8; 8];
    if !affix.is_ascii() {
        return None;
    }
    let slen = if vb.is_undef() {
        0
    } else if let Some((b, l)) = vb.as_small_str() {
        if !b[..l].is_ascii() {
            return None;
        }
        sbuf[..l].copy_from_slice(&b[..l]);
        l
    } else if let Some(sid) = vb.as_heap() {
        match heap.get(sid) {
            Some(HeapObj::Str(s)) => {
                if !s.is_ascii() {
                    return None;
                }
                s.len()
            }
            _ => return None,
        }
    } else {
        return None;
    };
    let total = affix.len().checked_add(slen)?;
    if total > max_str_bytes {
        return None;
    }
    if total <= 6 {
        let mut out = [0u8; 8];
        let sb: &[u8] = if vb.is_undef() {
            b""
        } else if vb.is_small_str() {
            &sbuf[..slen]
        } else {
            match vb.as_heap().and_then(|id| heap.get(id)) {
                Some(HeapObj::Str(s)) => s.as_bytes(),
                _ => return None,
            }
        };
        if is_suffix {
            out[..slen].copy_from_slice(sb);
            out[slen..total].copy_from_slice(affix);
        } else {
            out[..affix.len()].copy_from_slice(affix);
            out[affix.len()..total].copy_from_slice(sb);
        }
        return Value::from_small_bytes(&out[..total]);
    }
    let mut out = heap.take_scratch_str();
    if out.capacity() < total {
        out.reserve(total - out.len());
    }
    let sb_str: &str = if vb.is_undef() {
        ""
    } else if vb.is_small_str() {
        utf8_str_or_empty(&sbuf[..slen])
    } else {
        match vb.as_heap().and_then(|id| heap.get(id)) {
            Some(HeapObj::Str(s)) => s.as_str(),
            _ => return None,
        }
    };
    let affix_s = utf8_str_or_empty(affix);
    if is_suffix {
        out.push_str(sb_str);
        out.push_str(affix_s);
    } else {
        out.push_str(affix_s);
        out.push_str(sb_str);
    }
    Some(Value::from_heap(heap.alloc(HeapObj::Str(out))))
}

#[inline(never)]
fn fast_repeat_str(heap: &mut Heap, va: Value, vb: Value, max_str_bytes: usize) -> Option<Value> {
    let n = vb.as_inline_int()?;
    if !(0..=4096).contains(&n) {
        return None;
    }
    let count = n as usize;
    let mut sbuf = [0u8; 8];
    let slen = if let Some((b, l)) = va.as_small_str() {
        sbuf[..l].copy_from_slice(&b[..l]);
        l
    } else if let Some(sid) = va.as_heap() {
        match heap.get(sid) {
            Some(HeapObj::Str(s)) => s.len(),
            _ => return None,
        }
    } else {
        return None;
    };
    let total = slen.checked_mul(count)?;
    if total > 65536 || total > max_str_bytes {
        return None;
    }
    if total == 0 {
        return Some(SMALL_EMPTY);
    }
    if total <= 6 {
        let sb: &[u8] = if va.is_small_str() {
            &sbuf[..slen]
        } else {
            match va.as_heap().and_then(|id| heap.get(id)) {
                Some(HeapObj::Str(s)) => s.as_bytes(),
                _ => return None,
            }
        };
        let mut out = [0u8; 8];
        let mut pos = 0;
        for _ in 0..count {
            out[pos..pos + slen].copy_from_slice(sb);
            pos += slen;
        }
        return Value::from_small_bytes(&out[..total]);
    }
    let mut out = heap.take_scratch_str();
    if out.capacity() < total {
        out.reserve(total - out.len());
    }
    let sb_str: &str = if va.is_small_str() {
        utf8_str_or_empty(&sbuf[..slen])
    } else {
        match va.as_heap().and_then(|id| heap.get(id)) {
            Some(HeapObj::Str(s)) => s.as_str(),
            _ => return None,
        }
    };
    for _ in 0..count {
        out.push_str(sb_str);
    }
    Some(Value::from_heap(heap.alloc(HeapObj::Str(out))))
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
        let mut raw = [0u8; 16];
        raw[..plen].copy_from_slice(affix);
        let dl = write_usize_at_ptr(n as usize, raw[plen..].as_mut_ptr());
        let mk = pack_med_key(&raw[..plen + dl]);
        return m.try_inc_med_key(mk, delta);
    }
    let mut buf = [0u8; 40];
    let total = if is_suffix {
        let dl = write_i64_at_ptr(n, buf.as_mut_ptr());
        buf[dl..dl + plen].copy_from_slice(affix);
        dl + plen
    } else {
        buf[..plen].copy_from_slice(affix);
        let dl = write_i64_at_ptr(n, buf[plen..].as_mut_ptr());
        plen + dl
    };
    if total <= 15 {
        let mk = pack_med_key(&buf[..total]);
        m.try_inc_med_key(mk, delta)
    } else {
        let k_str = utf8_str_or_empty(&buf[..total]);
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
    let mut sbuf = [0u8; 48];
    let total = if is_suffix {
        let dl = if n >= 0 {
            write_usize_at_ptr(n as usize, sbuf.as_mut_ptr())
        } else {
            write_i64_at_ptr(n, sbuf.as_mut_ptr())
        };
        sbuf[dl..dl + plen].copy_from_slice(affix);
        dl + plen
    } else {
        sbuf[..plen].copy_from_slice(affix);
        let dl = if n >= 0 {
            write_usize_at_ptr(n as usize, sbuf[plen..].as_mut_ptr())
        } else {
            write_i64_at_ptr(n, sbuf[plen..].as_mut_ptr())
        };
        plen + dl
    };
    let k_str = utf8_str_or_empty(&sbuf[..total]);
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
    const D2: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
    if let (Some(na), Some(nb)) = (va.as_inline_int(), vb.as_inline_int()) {
        if (0..100).contains(&na) && (0..100).contains(&nb) && sep.len() == 1 {
            let Some(m) = heap.resolve_hash_mut(id) else {
                return Value::UNDEF;
            };
            let mut raw = [0u8; 8];
            let la = if na < 10 {
                raw[0] = b'0' + na as u8;
                1
            } else {
                let idx = (na as usize) * 2;
                raw[0..2].copy_from_slice(&D2[idx..idx + 2]);
                2
            };
            raw[la] = sep[0];
            let off = la + 1;
            let lb = if nb < 10 {
                raw[off] = b'0' + nb as u8;
                1
            } else {
                let idx = (nb as usize) * 2;
                raw[off..off + 2].copy_from_slice(&D2[idx..idx + 2]);
                2
            };
            let total = off + lb;
            let Some(kv) = Value::from_small_bytes(&raw[..total]) else {
                return Value::UNDEF;
            };
            return m.try_inc_small_key(kv, delta);
        }
        if na >= 0 && nb >= 0 && sep.len() <= 4 {
            if let (Ok(ua), Ok(ub)) = (usize::try_from(na), usize::try_from(nb)) {
                if ua < 1_000_000 && ub < 1_000_000 {
                    let Some(m) = heap.resolve_hash_mut(id) else {
                        return Value::UNDEF;
                    };
                    let mut buf = [0u8; 20];
                    let la = write_usize_at_ptr(ua, buf.as_mut_ptr());
                    if !sep.is_empty() {
                        buf[la..la + sep.len()].copy_from_slice(sep);
                    }
                    let off = la + sep.len();
                    let lb = write_usize_at_ptr(ub, buf[off..].as_mut_ptr());
                    let total = off + lb;
                    if total <= 6 {
                        let Some(kv) = Value::from_small_bytes(&buf[..total]) else {
                            return Value::UNDEF;
                        };
                        return m.try_inc_small_key(kv, delta);
                    } else if total <= 15 {
                        let mk = pack_med_key(&buf[..total]);
                        return m.try_inc_med_key(mk, delta);
                    }
                }
            }
        }
    } else if sep.is_empty() {
        if let (Some((pb, pl)), Some(nb)) = (va.as_small_str(), vb.as_inline_int()) {
            if nb >= 0 {
                if let Ok(un) = usize::try_from(nb) {
                    if let Some(kv) = fmt_prefix_num_sstr(&pb[..pl], un) {
                        let Some(m) = heap.resolve_hash_mut(id) else {
                            return Value::UNDEF;
                        };
                        return m.try_inc_small_key(kv, delta);
                    }
                    if un < 10_000_000 {
                        let dlen = decimal_len(un);
                        let total = pl + dlen;
                        if total <= 15 {
                            let Some(m) = heap.resolve_hash_mut(id) else {
                                return Value::UNDEF;
                            };
                            let mut raw = [0u8; 16];
                            raw[..pl].copy_from_slice(&pb[..pl]);
                            write_usize_at_ptr(un, raw[pl..].as_mut_ptr());
                            let mk = pack_med_key(&raw[..total]);
                            return m.try_inc_med_key(mk, delta);
                        }
                    }
                }
            }
        }
    }
    let mut slice = [0u8; 64];
    let Some(la) = write_val_fast(va, heap, &mut slice) else {
        return Value::UNDEF;
    };
    let slen = sep.len();
    if la + slen > 64 {
        return Value::UNDEF;
    }
    if slen > 0 {
        slice[la..la + slen].copy_from_slice(sep);
    }
    let Some(lb) = write_val_fast(vb, heap, &mut slice[la + slen..]) else {
        return Value::UNDEF;
    };
    let total = la + slen + lb;
    let Some(m) = heap.resolve_hash_mut(id) else {
        return Value::UNDEF;
    };
    if total <= 6 {
        let kv = small_str_from_bytes(&slice[..total]);
        m.try_inc_small_key(kv, delta)
    } else if total <= 15 {
        let mk = pack_med_key(&slice[..total]);
        m.try_inc_med_key(mk, delta)
    } else {
        let k_str = utf8_str_or_empty(&slice[..total]);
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
    raw[..plen].copy_from_slice(prefix);
    match dlen {
        1 => raw[plen] = b'0' + n as u8,
        2 => {
            let idx = n * 2;
            raw[plen..plen + 2].copy_from_slice(&D2[idx..idx + 2]);
        }
        3 => {
            raw[plen] = b'0' + (n / 100) as u8;
            let idx = (n % 100) * 2;
            raw[plen + 1..plen + 3].copy_from_slice(&D2[idx..idx + 2]);
        }
        4 => {
            let hi = (n / 100) * 2;
            let lo = (n % 100) * 2;
            raw[plen..plen + 2].copy_from_slice(&D2[hi..hi + 2]);
            raw[plen + 2..plen + 4].copy_from_slice(&D2[lo..lo + 2]);
        }
        5 => {
            let hi = n / 10000;
            let rem = n - hi * 10000;
            raw[plen] = b'0' + hi as u8;
            let mid = (rem / 100) * 2;
            let lo = (rem % 100) * 2;
            raw[plen + 1..plen + 3].copy_from_slice(&D2[mid..mid + 2]);
            raw[plen + 3..plen + 5].copy_from_slice(&D2[lo..lo + 2]);
        }
        _ => {
            let hi2 = (n / 10000) * 2;
            let rem = n - (n / 10000) * 10000;
            let mid = (rem / 100) * 2;
            let lo = (rem % 100) * 2;
            raw[plen..plen + 2].copy_from_slice(&D2[hi2..hi2 + 2]);
            raw[plen + 2..plen + 4].copy_from_slice(&D2[mid..mid + 2]);
            raw[plen + 4..plen + 6].copy_from_slice(&D2[lo..lo + 2]);
        }
    }
    Value::from_small_bytes(&raw[..total])
}


#[inline(always)]
fn is_perl_ws_inline(b: u8) -> bool {
    b <= b' ' && (b == b' ' || b == b'\n' || b == b'\t' || b == b'\r' || b == 0x0c)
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
            vec[idx] = small_str_from_bytes(tok_bytes);
        } else {
            if let Some(oid) = old.as_heap() {
                if heap.reuse_ascii_str_slot(oid, tok_bytes) {
                    *out_idx = idx + 1;
                    return;
                }
                heap.release(old);
            }
            let tok = utf8_str_or_empty(tok_bytes);
            vec[idx] = heap.alloc_str_slice(tok);
        }
    } else if tlen <= 6 {
        vec.push(small_str_from_bytes(tok_bytes));
    } else {
        let tok = utf8_str_or_empty(tok_bytes);
        vec.push(heap.alloc_str_slice(tok));
    }
    *out_idx = idx + 1;
}

#[allow(clippy::too_many_arguments)]
struct FastReadlineCtx<'a> {
    hot_cells: [GcId; 3],
    container_ic4: &'a [(GlobalSigil, SymId, SymId, GcId); 4],
    scalar_ic4: &'a [(SymId, SymId, GcId); 4],
    ascii_str_cache: &'a mut Option<(GcId, u32, usize)>,
    pos_map_empty: bool,
    has_tied_containers: bool,
    isa_array_mask: u64,
    cached_split_arr: &'a mut Option<GcId>,
    taint_sym: Option<SymId>,
    allow_lit_match: bool,
    allow_na_batch: bool,
    sig_hash_id: GcId,
    env_hash_id: GcId,
    max_str_bytes: usize,
    hot_slow_mask: u8,
}

#[derive(Copy, Clone)]
enum NaCond<'a> {
    Always,
    NumCmp { field: usize, cmp: u8, rhs: i64 },
    StrEq { field: usize, lit: &'a [u8], is_ne: bool },
}

#[derive(Copy, Clone)]
enum NaAction {
    AddField { target: GcId, field: usize, mul: i64 },
    IncScalar { target: GcId },
}

#[inline(always)]
fn parse_ascii_i48_bytes(bytes: &[u8]) -> Option<i64> {
    let len = bytes.len();
    if len == 0 || len > 14 {
        return None;
    }
    let mut i = 0usize;
    let neg = if bytes[0] == b'-' {
        if len == 1 {
            return None;
        }
        i = 1;
        true
    } else {
        false
    };
    let mut acc: i64 = 0;
    while i < len {
        let d = bytes[i].wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc * 10 + d as i64;
        i += 1;
    }
    Some(if neg { -acc } else { acc })
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn try_na_batch_hash_agg_io(
    io_id: GcId,
    hash_id: GcId,
    k_field: usize,
    v_field: usize,
    sep_byte_opt: Option<u8>,
    heap: &mut Heap,
    lineno_cell: GcId,
) {
    let need_fields = k_field.max(v_field) + 1;
    if need_fields > 16 || io_id == hash_id {
        return;
    }
    let mut total_lines: u64 = 0;
    let mut final_lineno: u64 = 0;
    let mut stop = false;
    while !stop {
        let (raw_buf, mut pos, raw_is_ascii, cur_lineno) = match heap.get_container_mut_fast(io_id) {
            Some(HeapObj::Io(io)) => {
                if io.raw_pos >= io.raw_buf.len() {
                    if io.is_eof_reached {
                        break;
                    }
                    if !matches!(io.fill_raw_buf(), Ok(n) if n > 0) {
                        break;
                    }
                }
                let buf = std::mem::take(&mut io.raw_buf);
                (buf, io.raw_pos, io.raw_is_ascii, io.lineno)
            }
            _ => break,
        };
        let buf_len = raw_buf.len();
        let mut lines_done: u64 = 0;
        let mut fields: [&[u8]; 16] = [&[]; 16];
        {
            let Some(HeapObj::Hash(hash)) = heap.get_container_mut_fast(hash_id) else {
                if let Some(HeapObj::Io(io)) = heap.get_container_mut_fast(io_id) {
                    io.raw_buf = raw_buf;
                }
                break;
            };
            while pos < buf_len {
                let rem = &raw_buf[pos..buf_len];
                let Some(nl_rel) = memchr::memchr(b'\n', rem) else {
                    stop = true;
                    break;
                };
                let line_len = nl_rel + 1;
                // Keep trailing line at end of buffer for the normal 1-line path
                // (preserves $_, @F, $., and EOF semantics).
                if line_len >= rem.len() {
                    break;
                }
                let line = &rem[..line_len];
                if !raw_is_ascii && !line.is_ascii() {
                    stop = true;
                    break;
                }
                let mut nf = 0usize;
                if let Some(sb) = sep_byte_opt {
                    let mut start = 0usize;
                    while nf < need_fields {
                        let mut q = start;
                        while q < line_len && line[q] != sb {
                            q += 1;
                        }
                        fields[nf] = &line[start..q];
                        nf += 1;
                        if q >= line_len {
                            break;
                        }
                        start = q + 1;
                    }
                } else {
                    let mut i = 0usize;
                    while i < line_len && nf < need_fields {
                        while i < line_len && is_perl_ws_inline(line[i]) {
                            i += 1;
                        }
                        if i >= line_len {
                            break;
                        }
                        let st = i;
                        while i < line_len && !is_perl_ws_inline(line[i]) {
                            i += 1;
                        }
                        fields[nf] = &line[st..i];
                        nf += 1;
                    }
                }
                if nf < need_fields {
                    stop = true;
                    break;
                }
                let Some(delta) = parse_ascii_i48_bytes(fields[v_field]) else {
                    stop = true;
                    break;
                };
                let key = fields[k_field];
                let old_v = if key.len() <= 6 {
                    let kv = small_str_from_bytes(key);
                    hash.try_inc_small_key(kv, delta)
                } else if key.len() <= 15 {
                    let mk = pack_med_key(key);
                    hash.try_inc_med_key(mk, delta)
                } else {
                    let ks = utf8_str_or_empty(key);
                    hash.try_inc_long_str(ks, delta)
                };
                if old_v.is_undef() {
                    stop = true;
                    break;
                }
                pos += line_len;
                lines_done += 1;
            }
        }
        let had_remaining_line = pos < buf_len;
        if let Some(HeapObj::Io(io)) = heap.get_container_mut_fast(io_id) {
            io.raw_buf = raw_buf;
            io.raw_pos = pos;
            if lines_done > 0 {
                io.lineno = cur_lineno + lines_done;
                final_lineno = io.lineno;
            }
            if lines_done == 0 {
                stop = true;
            } else if had_remaining_line && !stop {
                // Only refill past the held trailing line if we can swap to a fresh chunk without losing it.
                stop = true;
            }
        } else {
            break;
        }
        total_lines += lines_done;
    }
    if total_lines > 0 {
        if let Some(HeapObj::ScalarCell(ref mut lv)) = heap.get_container_mut_fast(lineno_cell) {
            let old_lv = *lv;
            *lv = Value::from_i48_unchecked(final_lineno as i64);
            if old_lv.is_heap() {
                heap.release(old_lv);
            }
        }
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn try_na_batch_agg_io(
    io_id: GcId,
    read_ip: usize,
    split_next_ip: usize,
    r_arr: Reg,
    arr_pkg: SymId,
    arr_name: SymId,
    sep_byte_opt: Option<u8>,
    sub: &CompiledSub,
    heap: &mut Heap,
    hot_cells: [GcId; 3],
    scalar_ic4: &[(SymId, SymId, GcId); 4],
    container_ic4: &[(GlobalSigil, SymId, SymId, GcId); 4],
    sig_hash_id: GcId,
    env_hash_id: GcId,
) {
    if sep_byte_opt == Some(b'\n') {
        return;
    }
    let ops = sub.ops.as_slice();
    let ops_len = ops.len();
    let mut p = split_next_ip;
    if let Some(&Op::ArrayLen { arr, .. }) = ops.get(p) {
        if arr == r_arr {
            p += 1;
        }
    }
    let leads_to_read = |tgt: usize| -> bool {
        tgt == read_ip
            || matches!(ops.get(tgt), Some(&Op::Jump { target }) if target as usize == read_ip)
    };
    // Fast check: `$h{$F[k]} += $F[v]` (7 ops)
    if p + 7 <= ops_len {
        if let (
            Op::GetGlobalContainer { dst: rh, sigil: GlobalSigil::Hash, pkg: hp, name: hn },
            Op::GetGlobalContainer { dst: ra1, sigil: GlobalSigil::Array, pkg: a1p, name: a1n },
            Op::ArrayGetImm { dst: rk, target: t1, idx: kidx },
            Op::GetGlobalContainer { dst: ra2, sigil: GlobalSigil::Array, pkg: a2p, name: a2n },
            Op::ArrayGetImm { dst: rv, target: t2, idx: vidx },
            Op::HashAddVal { target: rh2, key: rk2, rhs: rv2, want_val: false, .. },
            Op::Jump { target: jtgt },
        ) = (ops[p], ops[p + 1], ops[p + 2], ops[p + 3], ops[p + 4], ops[p + 5], ops[p + 6])
        {
            if a1p == arr_pkg
                && a1n == arr_name
                && a2p == arr_pkg
                && a2n == arr_name
                && t1 == ra1
                && t2 == ra2
                && rh2 == rh
                && rk2 == rk
                && rv2 == rv
                && leads_to_read(jtgt as usize)
            {
                if let Some(hash_id) = container_ic4.iter().find_map(|e| {
                    if e.0 == GlobalSigil::Hash
                        && e.1 == hp
                        && e.2 == hn
                        && e.3 != sig_hash_id
                        && e.3 != env_hash_id
                    {
                        Some(e.3)
                    } else {
                        None
                    }
                }) {
                    try_na_batch_hash_agg_io(
                        io_id,
                        hash_id,
                        kidx as usize,
                        vidx as usize,
                        sep_byte_opt,
                        heap,
                        hot_cells[2],
                    );
                    return;
                }
            }
        }
    }
    let mut max_field = 0usize;
    // 1. Optional guard condition on `$F[k]`
    let cond = if p + 4 <= ops_len {
        if let (
            Op::GetGlobalContainer { dst: ra, sigil: GlobalSigil::Array, pkg: ap, name: an },
            Op::ArrayGetImm { dst: rf, target: at, idx: fidx },
            Op::LoadConst { dst: rc, idx: cidx },
            Op::JumpUnlessNumCmp { cmp, a, b, target: skip_ip },
        ) = (ops[p], ops[p + 1], ops[p + 2], ops[p + 3])
        {
            if ap == arr_pkg && an == arr_name && at == ra && leads_to_read(skip_ip as usize) {
                if let Some(rhs) = sub.const_vals.get(cidx as usize).and_then(|v| v.as_inline_int()) {
                    let norm_cmp = if a == rf && b == rc {
                        Some(cmp)
                    } else if a == rc && b == rf {
                        Some(match cmp {
                            0 => 2,
                            1 => 3,
                            2 => 0,
                            3 => 1,
                            other => other,
                        })
                    } else {
                        None
                    };
                    if let Some(c) = norm_cmp {
                        let f = fidx as usize;
                        if f >= 16 {
                            return;
                        }
                        max_field = max_field.max(f);
                        p += 4;
                        NaCond::NumCmp { field: f, cmp: c, rhs }
                    } else {
                        NaCond::Always
                    }
                } else {
                    NaCond::Always
                }
            } else {
                NaCond::Always
            }
        } else if p + 5 <= ops_len {
            if let (
                Op::GetGlobalContainer { dst: ra, sigil: GlobalSigil::Array, pkg: ap, name: an },
                Op::ArrayGetImm { dst: rf, target: at, idx: fidx },
                Op::LoadStr { dst: rs, idx: sidx },
                Op::StrEq { dst: req, a, b } | Op::StrNe { dst: req, a, b },
                Op::JumpIfFalse { cond: jc, target: skip_ip },
            ) = (ops[p], ops[p + 1], ops[p + 2], ops[p + 3], ops[p + 4])
            {
                let is_ne = matches!(ops[p + 3], Op::StrNe { .. });
                if ap == arr_pkg
                    && an == arr_name
                    && at == ra
                    && jc == req
                    && ((a == rf && b == rs) || (a == rs && b == rf))
                    && leads_to_read(skip_ip as usize)
                {
                    if let Some(s) = sub.const_strs.get(sidx as usize) {
                        let f = fidx as usize;
                        if f >= 16 {
                            return;
                        }
                        max_field = max_field.max(f);
                        p += 5;
                        NaCond::StrEq { field: f, lit: s.as_bytes(), is_ne }
                    } else {
                        NaCond::Always
                    }
                } else {
                    NaCond::Always
                }
            } else {
                NaCond::Always
            }
        } else {
            NaCond::Always
        }
    } else {
        NaCond::Always
    };

    let lookup_scalar_ic = |pkg: SymId, name: SymId| -> Result<Option<GcId>, ()> {
        if name == SymId::WARNING_FLAG {
            return Err(());
        }
        for e in scalar_ic4 {
            if e.0 == pkg && e.1 == name {
                let cid = e.2;
                if cid == hot_cells[0] || cid == hot_cells[1] || cid == hot_cells[2] {
                    return Err(());
                }
                return Ok(Some(cid));
            }
        }
        Ok(None)
    };

    // 2. Parse 1..=2 scalar update actions up to the back-edge Jump
    let mut actions = [NaAction::IncScalar { target: GcId(u32::MAX) }; 2];
    let mut n_actions = 0usize;
    while p < ops_len {
        if let Op::Jump { target } = ops[p] {
            if leads_to_read(target as usize) {
                break;
            }
            return;
        }
        if n_actions >= 2 {
            return;
        }
        // Form A: `$s += $F[k] * mul` (7 ops)
        if p + 7 <= ops_len {
            if let (
                Op::GetGlobalContainer { dst: ra, sigil: GlobalSigil::Array, pkg: ap, name: an },
                Op::ArrayGetImm { dst: rf, target: at, idx: fidx },
                Op::LoadConst { dst: rk, idx: kidx },
                Op::Mul { dst: rp, a: ma, b: mb },
                Op::LoadGlobal { dst: rs, sigil: GlobalSigil::Scalar, pkg: sp, name: sn },
                Op::AddNoWarnLhs { dst: rsum, a: aa, b: ab } | Op::Add { dst: rsum, a: aa, b: ab },
                Op::StoreGlobal { sigil: GlobalSigil::Scalar, pkg: stp, name: stn, src: sts },
            ) = (ops[p], ops[p + 1], ops[p + 2], ops[p + 3], ops[p + 4], ops[p + 5], ops[p + 6])
            {
                if ap == arr_pkg
                    && an == arr_name
                    && at == ra
                    && ((ma == rf && mb == rk) || (ma == rk && mb == rf))
                    && ((aa == rs && ab == rp) || (aa == rp && ab == rs))
                    && stp == sp
                    && stn == sn
                    && sts == rsum
                {
                    let Some(mul) = sub.const_vals.get(kidx as usize).and_then(|v| v.as_inline_int()) else {
                        return;
                    };
                    let Ok(cid_opt) = lookup_scalar_ic(sp, sn) else {
                        return;
                    };
                    let f = fidx as usize;
                    if f >= 16 {
                        return;
                    }
                    max_field = max_field.max(f);
                    actions[n_actions] = NaAction::AddField {
                        target: cid_opt.unwrap_or(GcId(u32::MAX)),
                        field: f,
                        mul,
                    };
                    n_actions += 1;
                    p += 7;
                    continue;
                }
            }
        }
        // Form B: `$s += $F[k]` (5 ops)
        if p + 5 <= ops_len {
            if let (
                Op::GetGlobalContainer { dst: ra, sigil: GlobalSigil::Array, pkg: ap, name: an },
                Op::ArrayGetImm { dst: rf, target: at, idx: fidx },
                Op::LoadGlobal { dst: rs, sigil: GlobalSigil::Scalar, pkg: sp, name: sn },
                Op::AddNoWarnLhs { dst: rsum, a: aa, b: ab } | Op::Add { dst: rsum, a: aa, b: ab },
                Op::StoreGlobal { sigil: GlobalSigil::Scalar, pkg: stp, name: stn, src: sts },
            ) = (ops[p], ops[p + 1], ops[p + 2], ops[p + 3], ops[p + 4])
            {
                if ap == arr_pkg
                    && an == arr_name
                    && at == ra
                    && ((aa == rs && ab == rf) || (aa == rf && ab == rs))
                    && stp == sp
                    && stn == sn
                    && sts == rsum
                {
                    let Ok(cid_opt) = lookup_scalar_ic(sp, sn) else {
                        return;
                    };
                    let f = fidx as usize;
                    if f >= 16 {
                        return;
                    }
                    max_field = max_field.max(f);
                    actions[n_actions] = NaAction::AddField {
                        target: cid_opt.unwrap_or(GcId(u32::MAX)),
                        field: f,
                        mul: 1,
                    };
                    n_actions += 1;
                    p += 5;
                    continue;
                }
            }
        }
        // Form C: `$c++` (3 ops)
        if p + 3 <= ops_len {
            if let (
                Op::LoadGlobal { dst: rc, sigil: GlobalSigil::Scalar, pkg: sp, name: sn },
                Op::Inc { reg: ri },
                Op::StoreGlobal { sigil: GlobalSigil::Scalar, pkg: stp, name: stn, src: sts },
            ) = (ops[p], ops[p + 1], ops[p + 2])
            {
                if ri == rc && stp == sp && stn == sn && sts == rc {
                    let Ok(cid_opt) = lookup_scalar_ic(sp, sn) else {
                        return;
                    };
                    actions[n_actions] = NaAction::IncScalar {
                        target: cid_opt.unwrap_or(GcId(u32::MAX)),
                    };
                    n_actions += 1;
                    p += 3;
                    continue;
                }
            }
        }
        return;
    }
    if n_actions == 0 || p >= ops_len {
        return;
    }
    // Check if all target scalars are warm inline ints; if not, still allow skipping non-matching lines when guarded!
    let t0 = match actions[0] {
        NaAction::AddField { target, .. } | NaAction::IncScalar { target } => target,
    };
    let t1 = if n_actions == 2 {
        match actions[1] {
            NaAction::AddField { target, .. } | NaAction::IncScalar { target } => target,
        }
    } else {
        GcId(u32::MAX)
    };
    let (targets_warm, mut acc0, mut acc1) = if t0 != GcId(u32::MAX) {
        if let Some(v0) = heap.cell_get(t0).as_inline_int() {
            if n_actions == 2 {
                if t1 != GcId(u32::MAX) && t1 != t0 {
                    if let Some(v1) = heap.cell_get(t1).as_inline_int() {
                        (true, v0, v1)
                    } else {
                        (false, 0, 0)
                    }
                } else {
                    (false, 0, 0)
                }
            } else {
                (true, v0, 0)
            }
        } else {
            (false, 0, 0)
        }
    } else {
        (false, 0, 0)
    };
    if !targets_warm && matches!(cond, NaCond::Always) {
        return;
    }

    // 3. Tight zero-alloc, zero-copy buffered scan over `io.raw_buf`!
    // Always leaves the last line of the current chunk for the regular 1-line path
    // so $_, @F, and $. have exact state on EOF / chunk boundaries.
    let mut lines_done: u64 = 0;
    let mut final_lineno: u64 = 0;
    if let Some(HeapObj::Io(io)) = heap.get_container_mut_fast(io_id) {
        if io.raw_pos >= io.raw_buf.len() {
            if io.is_eof_reached {
                return;
            }
            if !matches!(io.fill_raw_buf(), Ok(n) if n > 0) {
                return;
            }
        }
        let raw_is_ascii = io.raw_is_ascii;
        let buf_all = io.raw_buf.as_slice();
        let buf_len = buf_all.len();
        let mut pos = io.raw_pos;
        let mut fields: [&[u8]; 16] = [&[]; 16];
        let need_fields = max_field + 1;

        loop {
            let rem = &buf_all[pos..buf_len];
            let Some(nl_rel) = memchr::memchr(b'\n', rem) else {
                break;
            };
            let line_len = nl_rel + 1;
            // Keep at least 1 trailing line in the chunk for the normal path (also covers EOF!).
            if line_len >= rem.len() {
                break;
            }
            let line = &rem[..line_len];
            if !raw_is_ascii && !line.is_ascii() {
                break;
            }
            // Project fields 0..=max_field directly as byte slices
            let mut nf = 0usize;
            if let Some(sb) = sep_byte_opt {
                let mut start = 0usize;
                while nf < need_fields {
                    let mut q = start;
                    while q < line_len && line[q] != sb {
                        q += 1;
                    }
                    fields[nf] = &line[start..q];
                    nf += 1;
                    if q >= line_len {
                        break;
                    }
                    start = q + 1;
                }
            } else {
                let mut i = 0usize;
                while i < line_len && nf < need_fields {
                    while i < line_len && is_perl_ws_inline(line[i]) {
                        i += 1;
                    }
                    if i >= line_len {
                        break;
                    }
                    let st = i;
                    while i < line_len && !is_perl_ws_inline(line[i]) {
                        i += 1;
                    }
                    fields[nf] = &line[st..i];
                    nf += 1;
                }
            }
            if nf < need_fields {
                break;
            }
            // Evaluate optional guard
            let pass = match cond {
                NaCond::Always => true,
                NaCond::NumCmp { field, cmp, rhs } => {
                    let Some(lhs) = parse_ascii_i48_bytes(fields[field]) else {
                        break;
                    };
                    match cmp {
                        0 => lhs < rhs,
                        1 => lhs <= rhs,
                        2 => lhs > rhs,
                        3 => lhs >= rhs,
                        4 => lhs == rhs,
                        _ => lhs != rhs,
                    }
                }
                NaCond::StrEq { field, lit, is_ne } => (fields[field] == lit) ^ is_ne,
            };
            if pass {
                if !targets_warm {
                    break;
                }
                let nxt0 = match actions[0] {
                    NaAction::AddField { field, mul, .. } => {
                        let Some(fv) = parse_ascii_i48_bytes(fields[field]) else {
                            break;
                        };
                        let Some(prod) = fv.checked_mul(mul) else {
                            break;
                        };
                        let Some(sum) = acc0.checked_add(prod) else {
                            break;
                        };
                        if !(INT48_MIN..=INT48_MAX).contains(&sum) {
                            break;
                        }
                        sum
                    }
                    NaAction::IncScalar { .. } => {
                        if acc0 >= INT48_MAX {
                            break;
                        }
                        acc0 + 1
                    }
                };
                if n_actions == 2 {
                    let nxt1 = match actions[1] {
                        NaAction::AddField { field, mul, .. } => {
                            let Some(fv) = parse_ascii_i48_bytes(fields[field]) else {
                                break;
                            };
                            let Some(prod) = fv.checked_mul(mul) else {
                                break;
                            };
                            let Some(sum) = acc1.checked_add(prod) else {
                                break;
                            };
                            if !(INT48_MIN..=INT48_MAX).contains(&sum) {
                                break;
                            }
                            sum
                        }
                        NaAction::IncScalar { .. } => {
                            if acc1 >= INT48_MAX {
                                break;
                            }
                            acc1 + 1
                        }
                    };
                    acc1 = nxt1;
                }
                acc0 = nxt0;
            }
            pos += line_len;
            lines_done += 1;
        }
        if lines_done > 0 {
            io.raw_pos = pos;
            io.lineno += lines_done;
            final_lineno = io.lineno;
        }
    }
    if lines_done > 0 {
        if let Some(HeapObj::ScalarCell(ref mut lv)) = heap.get_container_mut_fast(hot_cells[2]) {
            let old_lv = *lv;
            *lv = Value::from_i48_unchecked(final_lineno as i64);
            if old_lv.is_heap() {
                heap.release(old_lv);
            }
        }
        if targets_warm {
            if let Some(HeapObj::ScalarCell(ref mut v0)) = heap.get_container_mut_fast(t0) {
                *v0 = Value::from_i48_unchecked(acc0);
            }
            if n_actions == 2 {
                if let Some(HeapObj::ScalarCell(ref mut v1)) = heap.get_container_mut_fast(t1) {
                    *v1 = Value::from_i48_unchecked(acc1);
                }
            }
        }
    }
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
    let isa_array_mask = ctx.isa_array_mask;
    let cached_split_arr = &mut *ctx.cached_split_arr;
    if (ctx.hot_slow_mask & HOT_SLOW_READLINE) != 0 {
        return None;
    }
    let nl_val = SMALL_NL;
    if heap.cell_get(irs_cell) != nl_val {
        return None;
    }
    if heap.max_heap_bytes != 0 || ctx.max_str_bytes < 128 * 1024 * 1024 {
        return None;
    }
    if let Some(HeapObj::Io(io)) = heap.get_mut(io_id) {
        if io.utf8_layer || io.last_bad_utf8_byte.is_some() {
            return None;
        }
        if io.raw_pos >= io.raw_buf.len() && !io.is_eof_reached {
            let _ = io.fill_raw_buf();
        }
        if io.raw_pos < io.raw_buf.len()
            && memchr::memchr(b'\n', &io.raw_buf[io.raw_pos..]).is_none()
            && !io.is_eof_reached
        {
            return None;
        }
    } else {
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
                ) if sa == r_arr && ss == r_sr => Some((r_arr, r_sr, arr_pkg, arr_name, None, ip + 6)),
                (
                    Op::GetGlobalContainer { dst: r_arr, sigil: GlobalSigil::Array, pkg: arr_pkg, name: arr_name },
                    Op::LoadGlobal { dst: r_sr, sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: SymId::UNDERSCORE },
                    Op::SplitLitToArray { dst_arr: sa, src_str: ss, sep_idx },
                ) if sa == r_arr && ss == r_sr => {
                    let sep = const_strs[sep_idx as usize].as_bytes();
                    if sep.len() == 1 && sep[0].is_ascii() {
                        Some((r_arr, r_sr, arr_pkg, arr_name, Some(sep[0]), ip + 6))
                    } else {
                        None
                    }
                }
                (
                    Op::GetGlobalContainer { dst: r_arr, sigil: GlobalSigil::Array, pkg: arr_pkg, name: arr_name },
                    Op::LoadGlobal { dst: r_sr, sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: SymId::UNDERSCORE },
                    Op::LoadGlobal { dst: r_taint, sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: tname },
                ) if ip + 8 < ops_len && Some(tname) == ctx.taint_sym => {
                    match (ops[ip + 6], ops[ip + 7], ops[ip + 8]) {
                        (
                            Op::JumpIfTrue { cond: jc, .. },
                            Op::SplitSpaceToArray { dst_arr: sa, src_str: ss },
                            Op::Jump { target: pc_done },
                        ) if jc == r_taint && sa == r_arr && ss == r_sr => {
                            Some((r_arr, r_sr, arr_pkg, arr_name, None, pc_done as usize))
                        }
                        (
                            Op::JumpIfTrue { cond: jc, .. },
                            Op::SplitLitToArray { dst_arr: sa, src_str: ss, sep_idx },
                            Op::Jump { target: pc_done },
                        ) if jc == r_taint && sa == r_arr && ss == r_sr => {
                            let sep = const_strs[sep_idx as usize].as_bytes();
                            if sep.len() == 1 && sep[0].is_ascii() {
                                Some((r_arr, r_sr, arr_pkg, arr_name, Some(sep[0]), pc_done as usize))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some((r_arr, r_sr, arr_pkg, arr_name, sep_byte_opt, split_next_ip)) = split_match {
                let arr_id_opt = container_ic4.iter().find_map(|e| {
                    if e.0 == GlobalSigil::Array
                        && e.1 == arr_pkg
                        && e.2 == arr_name
                        && (isa_array_mask & (1u64 << (e.3.0 & 63))) == 0
                    {
                        Some(e.3)
                    } else {
                        None
                    }
                });
                if let Some(arr_id) = arr_id_opt {
                    if ctx.allow_na_batch && ip >= 1 {
                        try_na_batch_agg_io(
                            io_id,
                            ip - 1,
                            split_next_ip,
                            r_arr,
                            arr_pkg,
                            arr_name,
                            sep_byte_opt,
                            sub,
                            heap,
                            ctx.hot_cells,
                            ctx.scalar_ic4,
                            ctx.container_ic4,
                            ctx.sig_hash_id,
                            ctx.env_hash_id,
                        );
                    }
                    if ascii_str_cache.is_some() {
                        *ascii_str_cache = None;
                    }
                    let mut line_scratch = [0u8; 512];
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
                                        line_scratch[..line_len].copy_from_slice(&avail[..line_len]);
                                        io.raw_pos += line_len;
                                        io.lineno += 1;
                                        raw_line_info = Some((line_len, io.lineno));
                                    }
                                }
                            }
                        }
                    }
                    if at_eof {
                        return None;
                    }
                    if let Some((line_len, lineno)) = raw_line_info {
                        let bytes = &line_scratch[..line_len];
                        let dst_val = regs[dst as usize];
                        let fast_reused = dst_val
                            .as_heap()
                            .is_some_and(|sid| heap.reuse_underscore_ascii_fast(sid, underscore_cell, bytes));
                        if !fast_reused {
                            let line_str = utf8_str_or_empty(bytes);
                            let reusable_id = dst_val.as_heap().filter(|&id| {
                                matches!(heap.get(id), Some(HeapObj::Str(_))) && heap.rc_of(id) == 1
                            });
                            if let Some(sid) = reusable_id {
                                heap.reuse_ascii_str_slot(sid, bytes);
                                heap.cell_set(underscore_cell, dst_val);
                            } else {
                                let u_val = heap.cell_get(underscore_cell);
                                let u_reusable = u_val.as_heap().filter(|&id| {
                                    matches!(heap.get(id), Some(HeapObj::Str(_))) && heap.rc_of(id) == 1
                                });
                                if let Some(uid) = u_reusable {
                                    heap.reuse_ascii_str_slot(uid, bytes);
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
                        }
                        if let Some(HeapObj::ScalarCell(ref mut lv)) = heap.get_container_mut_fast(lineno_cell) {
                            let old_lv = *lv;
                            *lv = Value::from_i48_unchecked(lineno as i64);
                            if old_lv.is_heap() { heap.release(old_lv); }
                        }
                        let mut vec = if let Some(HeapObj::Array(a)) = heap.get_container_mut_fast(arr_id) {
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
                                    while p < line_len && bytes[p] != sb {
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
                                    let empty_v = SMALL_EMPTY;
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
                            let mut i = 0usize;
                            while i < line_len {
                                while i < line_len && is_perl_ws_inline(bytes[i]) {
                                    i += 1;
                                }
                                if i >= line_len { break; }
                                let st = i;
                                while i < line_len && !is_perl_ws_inline(bytes[i]) {
                                    i += 1;
                                }
                                let tok_bytes = &bytes[st..i];
                                write_split_tok(heap, &mut vec, &mut out_idx, prev_len, tok_bytes);
                            }
                        }
                        if out_idx < vec.len() {
                            for k in out_idx..vec.len() {
                                if vec[k].is_heap() { heap.release(vec[k]); }
                            }
                            vec.truncate(out_idx);
                        }
                        if let Some(HeapObj::Array(a)) = heap.get_container_mut_fast(arr_id) {
                            *a = vec;
                        }
                        let rd = &mut regs[r_def as usize];
                        if *rd != Value::ONE {
                            let old_rd = *rd;
                            *rd = Value::ONE;
                            if old_rd.is_heap() { heap.release(old_rd); }
                        }
                        if r_sr != r_def && r_sr != dst {
                            let rs = &mut regs[r_sr as usize];
                            if !rs.is_undef() {
                                let old_rs = *rs;
                                *rs = Value::UNDEF;
                                if old_rs.is_heap() { heap.release(old_rs); }
                            }
                        }
                        if let Some(&Op::ArrayLen { dst: al_dst, arr: al_arr }) = ops.get(split_next_ip) {
                            if al_arr == r_arr {
                                if al_dst != r_arr {
                                    let arr_val = Value::from_heap(arr_id);
                                    if regs[r_arr as usize] != arr_val {
                                        heap.retain_id(arr_id);
                                        let old_ra = regs[r_arr as usize];
                                        regs[r_arr as usize] = arr_val;
                                        if old_ra.is_heap() { heap.release(old_ra); }
                                    }
                                }
                                let slot = &mut regs[al_dst as usize];
                                let old = *slot;
                                *slot = Value::from_i48_unchecked(out_idx as i64);
                                if old.is_heap() { heap.release(old); }
                                return Some(split_next_ip + 1);
                            }
                        }
                        let arr_val = Value::from_heap(arr_id);
                        if regs[r_arr as usize] != arr_val {
                            heap.retain_id(arr_id);
                            let old_ra = regs[r_arr as usize];
                            regs[r_arr as usize] = arr_val;
                            if old_ra.is_heap() { heap.release(old_ra); }
                        }
                        return Some(split_next_ip);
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
                        Some((r_arr, r_sr, Some(sep_idx), ip + 6))
                    } else {
                        None
                    }
                }
                (
                    Op::NewArray { dst: r_arr },
                    Op::LoadGlobal { dst: r_sr, sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: SymId::UNDERSCORE },
                    Op::SplitSpaceToArray { dst_arr: sa, src_str: ss },
                ) if sa == r_arr && ss == r_sr => Some((r_arr, r_sr, None, ip + 6)),
                (
                    Op::NewArray { dst: r_arr },
                    Op::LoadGlobal { dst: r_sr, sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: SymId::UNDERSCORE },
                    Op::LoadGlobal { dst: r_taint, sigil: GlobalSigil::Scalar, pkg: SymId::MAIN, name: tname },
                ) if ip + 8 < ops_len && Some(tname) == ctx.taint_sym => {
                    match (ops[ip + 6], ops[ip + 7], ops[ip + 8]) {
                        (
                            Op::JumpIfTrue { cond: jc, .. },
                            Op::SplitLitToArray { dst_arr: sa, src_str: ss, sep_idx },
                            Op::Jump { target: pc_done },
                        ) if jc == r_taint && sa == r_arr && ss == r_sr => {
                            let sep = const_strs[sep_idx as usize].as_bytes();
                            if !sep.is_empty() && sep.is_ascii() {
                                Some((r_arr, r_sr, Some(sep_idx), pc_done as usize))
                            } else {
                                None
                            }
                        }
                        (
                            Op::JumpIfTrue { cond: jc, .. },
                            Op::SplitSpaceToArray { dst_arr: sa, src_str: ss },
                            Op::Jump { target: pc_done },
                        ) if jc == r_taint && sa == r_arr && ss == r_sr => {
                            Some((r_arr, r_sr, None, pc_done as usize))
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some((r_arr, r_sr, sep_idx_opt, split_next_ip)) = is_split_match {
                let mut line_scratch = [0u8; 512];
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
                                    line_scratch[..line_len].copy_from_slice(&avail[..line_len]);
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
                    return None;
                }
                if let Some((line_len, lineno)) = raw_line_info {
                    if ascii_str_cache.is_some() {
                        *ascii_str_cache = None;
                    }
                    let bytes = &line_scratch[..line_len];
                    let line_str = utf8_str_or_empty(bytes);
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
                                    while p < line_len && bytes[p] != sb {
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
                                    let empty_v = SMALL_EMPTY;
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
                            while i < line_len && is_perl_ws_inline(bytes[i]) {
                                i += 1;
                            }
                            if i >= line_len { break; }
                            let st = i;
                            while i < line_len && !is_perl_ws_inline(bytes[i]) {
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
                    if let Some(&Op::ArrayLen { dst: al_dst, arr: al_arr }) = ops.get(split_next_ip) {
                        if al_arr == r_arr && al_dst != r_arr {
                            let slot = &mut regs[al_dst as usize];
                            let old = *slot;
                            *slot = Value::from_i48_unchecked(out_idx as i64);
                            if old.is_heap() { heap.release(old); }
                            return Some(split_next_ip + 1);
                        }
                    }
                    return Some(split_next_ip);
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
                if r_def != dst {
                    let dst_val = regs[dst as usize];
                    if let Some(sid) = dst_val.as_heap() {
                        let rc = heap.rc_of(sid);
                        let is_str = matches!(heap.get(sid), Some(HeapObj::Str(_)));
                        let same_u = regs[r_u as usize] == dst_val;
                        let reuse_ok = is_str
                            && heap.cell_get(underscore_cell) == dst_val
                            && ((rc == 3 && same_u && r_u != dst)
                                || (rc == 2 && (!same_u || r_u == dst)));
                        if reuse_ok {
                            // General `while (<>) { ... if /lit/ }` filter fusion: skip non-matching
                            // ASCII lines directly inside `io.raw_buf` without copying into `$_`.
                            if ctx.allow_lit_match && ip >= 1 && ip + 5 < ops_len {
                                let read_ip = ip - 1;
                                if let (
                                    Op::MatchRegex {
                                        dst: rm,
                                        target: rt,
                                        rx_idx,
                                        negated,
                                        ctx: mctx,
                                    },
                                    Op::JumpIfFalse { cond: jc, target: jtarget },
                                ) = (ops[ip + 4], ops[ip + 5])
                                {
                                    let loops_back = jtarget as usize == read_ip
                                        || matches!(
                                            ops.get(jtarget as usize),
                                            Some(Op::Jump { target }) if *target as usize == read_ip
                                        );
                                    if rt == r_u
                                        && jc == rm
                                        && mctx != Context::List
                                        && rm != dst
                                        && loops_back
                                    {
                                        if let Some(Some(rx)) = sub.regexes.get(rx_idx as usize) {
                                            if !rx.flags.global
                                                && !rx.flags.keep_pos
                                                && !rx.flags.match_once
                                                && !rx.flags.preserve_match
                                                && rx.capture_names.is_empty()
                                            {
                                                if let RegexBackend::Literal(finder) = &rx.backend {
                                                    // Batch `$c++ if /lit/` directly across `io.raw_buf` without
                                                    // copying lines into `$_` or returning to the VM loop.
                                                    if ctx.allow_na_batch && ip + 9 < ops_len {
                                                        if let (
                                                            Op::LoadGlobal { dst: r_c, sigil: GlobalSigil::Scalar, pkg: c_pkg, name: c_name },
                                                            Op::Inc { reg: r_inc },
                                                            Op::StoreGlobal { sigil: GlobalSigil::Scalar, pkg: c_pkg2, name: c_name2, src: r_st },
                                                            Op::Jump { target: back_ip },
                                                        ) = (ops[ip + 6], ops[ip + 7], ops[ip + 8], ops[ip + 9])
                                                        {
                                                            if r_inc == r_c
                                                                && r_st == r_c
                                                                && c_pkg2 == c_pkg
                                                                && c_name2 == c_name
                                                                && c_name != SymId::WARNING_FLAG
                                                                && back_ip as usize == read_ip
                                                            {
                                                                if let Some(c_cell) = ctx.scalar_ic4.iter().find_map(|e| {
                                                                    if e.0 == c_pkg
                                                                        && e.1 == c_name
                                                                        && e.2 != ctx.hot_cells[0]
                                                                        && e.2 != ctx.hot_cells[1]
                                                                        && e.2 != ctx.hot_cells[2]
                                                                    {
                                                                        Some(e.2)
                                                                    } else {
                                                                        None
                                                                    }
                                                                }) {
                                                                    let cur_v = heap.cell_get(c_cell);
                                                                    let base_opt = if cur_v.is_undef() {
                                                                        Some((0i64, true))
                                                                    } else {
                                                                        cur_v.as_inline_int().map(|i| (i, false))
                                                                    };
                                                                    if let Some((base, was_undef)) = base_opt {
                                                                        let mut lines_done: u64 = 0;
                                                                        let mut matched: i64 = 0;
                                                                        let mut final_lineno: u64 = 0;
                                                                        if let Some(HeapObj::Io(io)) = heap.get_container_mut_fast(io_id) {
                                                                            loop {
                                                                                if io.raw_pos >= io.raw_buf.len() {
                                                                                    if io.is_eof_reached {
                                                                                        break;
                                                                                    }
                                                                                    if !matches!(io.fill_raw_buf(), Ok(n) if n > 0) {
                                                                                        break;
                                                                                    }
                                                                                }
                                                                                let avail = &io.raw_buf[io.raw_pos..];
                                                                                let Some(nl_rel) = memchr::memchr(b'\n', avail) else {
                                                                                    break;
                                                                                };
                                                                                let line_len = nl_rel + 1;
                                                                                if line_len > 512
                                                                                    || (!io.raw_is_ascii && !avail[..line_len].is_ascii())
                                                                                {
                                                                                    break;
                                                                                }
                                                                                // Keep final line of the last chunk for normal EOF/$. path.
                                                                                if line_len >= avail.len() && io.is_eof_reached {
                                                                                    break;
                                                                                }
                                                                                let line = &avail[..line_len];
                                                                                let hit = finder.find(line).is_some() ^ negated;
                                                                                if hit {
                                                                                    if base.checked_add(matched + 1).is_none_or(|v| v > INT48_MAX) {
                                                                                        break;
                                                                                    }
                                                                                    matched += 1;
                                                                                }
                                                                                io.raw_pos += line_len;
                                                                                io.lineno += 1;
                                                                                lines_done += 1;
                                                                                final_lineno = io.lineno;
                                                                                if io.raw_pos >= io.raw_buf.len() && !io.is_eof_reached {
                                                                                    let _ = io.fill_raw_buf();
                                                                                }
                                                                            }
                                                                        }
                                                                        if lines_done > 0 {
                                                                            if let Some(HeapObj::ScalarCell(ref mut lv)) = heap.get_container_mut_fast(lineno_cell) {
                                                                                let old_lv = *lv;
                                                                                *lv = Value::from_i48_unchecked(final_lineno as i64);
                                                                                if old_lv.is_heap() {
                                                                                    heap.release(old_lv);
                                                                                }
                                                                            }
                                                                            if matched > 0 || !was_undef {
                                                                                if let Some(HeapObj::ScalarCell(ref mut cv)) = heap.get_container_mut_fast(c_cell) {
                                                                                    *cv = Value::from_i48_unchecked(base + matched);
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    let mut stack_buf = [0u8; 512];
                                                    let mut matched_line: Option<(usize, u64)> = None;
                                                    let mut advanced_lineno: Option<u64> = None;
                                                    if let Some(HeapObj::Io(io)) = heap.get_mut(io_id) {
                                                        loop {
                                                            if io.raw_pos >= io.raw_buf.len() {
                                                                if io.is_eof_reached {
                                                                    break;
                                                                }
                                                                if !matches!(io.fill_raw_buf(), Ok(n) if n > 0) {
                                                                    break;
                                                                }
                                                            }
                                                            let avail = &io.raw_buf[io.raw_pos..];
                                                            let Some(nl_rel) = memchr::memchr(b'\n', avail) else {
                                                                break;
                                                            };
                                                            let line_len = nl_rel + 1;
                                                            if line_len > 512
                                                                || (!io.raw_is_ascii && !avail[..line_len].is_ascii())
                                                            {
                                                                break;
                                                            }
                                                            let line = &avail[..line_len];
                                                            let hit = finder.find(line).is_some() ^ negated;
                                                            io.raw_pos += line_len;
                                                            io.lineno += 1;
                                                            advanced_lineno = Some(io.lineno);
                                                            if hit {
                                                                stack_buf[..line_len].copy_from_slice(line);
                                                                matched_line = Some((line_len, io.lineno));
                                                                break;
                                                            }
                                                        }
                                                    }
                                                    if let Some((line_len, ln)) = matched_line {
                                                        let bytes = &stack_buf[..line_len];
                                                        let s_line = utf8_str_or_empty(bytes);
                                                        if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(sid) {
                                                            s.clear();
                                                            s.push_str(s_line);
                                                        }
                                                        if let Some(HeapObj::ScalarCell(ref mut lv)) =
                                                            heap.get_mut(lineno_cell)
                                                        {
                                                            if !lv.is_heap() {
                                                                *lv = Value::from_i48_unchecked(ln as i64);
                                                            } else {
                                                                let old_lv = *lv;
                                                                *lv = Value::from_i48_unchecked(ln as i64);
                                                                heap.release(old_lv);
                                                            }
                                                        }
                                                        if r_def != r_u && r_def != rm {
                                                            let ds = &mut regs[r_def as usize];
                                                            let old_d = *ds;
                                                            *ds = Value::ONE;
                                                            if old_d.is_heap() {
                                                                heap.release(old_d);
                                                            }
                                                        }
                                                        if r_u != dst && r_u != rm && !same_u {
                                                            heap.retain(dst_val);
                                                            let ru = &mut regs[r_u as usize];
                                                            let old_u = *ru;
                                                            *ru = dst_val;
                                                            if old_u.is_heap() {
                                                                heap.release(old_u);
                                                            }
                                                        }
                                                        let ms = &mut regs[rm as usize];
                                                        let old_m = *ms;
                                                        *ms = Value::ONE;
                                                        if old_m.is_heap() {
                                                            heap.release(old_m);
                                                        }
                                                        return Some(ip + 6);
                                                    }
                                                    if let Some(ln) = advanced_lineno {
                                                        if let Some(HeapObj::ScalarCell(ref mut lv)) =
                                                            heap.get_mut(lineno_cell)
                                                        {
                                                            if !lv.is_heap() {
                                                                *lv = Value::from_i48_unchecked(ln as i64);
                                                            } else {
                                                                let old_lv = *lv;
                                                                *lv = Value::from_i48_unchecked(ln as i64);
                                                                heap.release(old_lv);
                                                            }
                                                        }
                                                        return None;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            let mut stack_buf = [0u8; 512];
                            let mut fast_line: Option<(usize, u64)> = None;
                            let mut at_eof = false;
                            if let Some(HeapObj::Io(io)) = heap.get_mut(io_id) {
                                if io.raw_pos >= io.raw_buf.len() {
                                    if io.is_eof_reached {
                                        at_eof = true;
                                    } else if !matches!(io.fill_raw_buf(), Ok(n) if n > 0) {
                                        at_eof = true;
                                    }
                                }
                                if !at_eof && io.raw_pos < io.raw_buf.len() {
                                    let avail = &io.raw_buf[io.raw_pos..];
                                    if let Some(nl_rel) = memchr::memchr(b'\n', avail) {
                                        let line_len = nl_rel + 1;
                                        if line_len <= 512 && (io.raw_is_ascii || avail[..line_len].is_ascii()) {
                                            stack_buf[..line_len].copy_from_slice(&avail[..line_len]);
                                            io.raw_pos += line_len;
                                            io.lineno += 1;
                                            fast_line = Some((line_len, io.lineno));
                                        }
                                    }
                                }
                            } else {
                                at_eof = true;
                            }
                            if !at_eof {
                                let (got, lineno) = if let Some((line_len, ln)) = fast_line {
                                    let s_line = utf8_str_or_empty(&stack_buf[..line_len]);
                                    if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(sid) {
                                        s.clear();
                                        s.push_str(s_line);
                                    }
                                    (true, ln)
                                } else {
                                    let mut tmp = String::new();
                                    if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(sid) {
                                        std::mem::swap(s, &mut tmp);
                                    }
                                    let res = if let Some(HeapObj::Io(io)) = heap.get_mut(io_id) {
                                        let g = io.read_line_into(&mut tmp).unwrap_or(false);
                                        (g, io.lineno)
                                    } else {
                                        (false, 0)
                                    };
                                    if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(sid) {
                                        std::mem::swap(s, &mut tmp);
                                    }
                                    res
                                };
                                if got {
                                    if r_u != dst && !same_u {
                                        heap.retain(dst_val);
                                        let ru = &mut regs[r_u as usize];
                                        let old_u = *ru;
                                        *ru = dst_val;
                                        if old_u.is_heap() { heap.release(old_u); }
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
                                    if r_def != r_u {
                                        let ds = &mut regs[r_def as usize];
                                        let old_d = *ds;
                                        *ds = Value::ONE;
                                        if old_d.is_heap() { heap.release(old_d); }
                                    }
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
                    return None;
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
fn fast_split_space_to_array(
    heap: &mut Heap,
    arr_v: Value,
    str_v: Value,
    isa_array_mask: u64,
    hot_slow_mask: u8,
) -> bool {
    if (hot_slow_mask & HOT_SLOW_SPLIT_ARR) != 0 {
        return false;
    }
    let Some(arr_id) = arr_v.as_heap() else {
        return false;
    };
    if (isa_array_mask & (1u64 << (arr_id.0 & 63))) != 0 {
        return false;
    }
    let mut sbuf = [0u8; 512];
    let mut ok = false;
    let mut sl = 0usize;
    if let Some((b, l)) = str_v.as_small_str() {
        if b[..l].is_ascii() {
            sbuf[..l].copy_from_slice(&b[..l]);
            sl = l;
            ok = true;
        }
    } else if let Some(sid) = str_v.as_heap() {
        let is_ascii_cached = heap.str_is_ascii(sid);
        if let Some(HeapObj::Str(s)) = heap.get(sid) {
            if s.len() <= 512 && is_ascii_cached.unwrap_or_else(|| s.is_ascii()) {
                sbuf[..s.len()].copy_from_slice(s.as_bytes());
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
    let bytes = &sbuf[..sl];
    let mut i = 0usize;
    let mut out_idx = 0usize;
    while i < sl {
        while i < sl && is_perl_ws_inline(bytes[i]) {
            i += 1;
        }
        if i >= sl {
            break;
        }
        let start = i;
        while i < sl && !is_perl_ws_inline(bytes[i]) {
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
                vec[out_idx] = small_str_from_bytes(tok_bytes);
                out_idx += 1;
                continue;
            }
            if let Some(oid) = old.as_heap() {
                if heap.rc_of(oid) == 1 {
                    if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(oid) {
                        let tok = utf8_str_or_empty(tok_bytes);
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
            let tok = utf8_str_or_empty(tok_bytes);
            vec[out_idx] = heap.alloc_str_val(tok);
        } else if tlen <= 6 {
            vec.push(small_str_from_bytes(tok_bytes));
        } else {
            let tok = utf8_str_or_empty(tok_bytes);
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
    isa_array_mask: u64,
    hot_slow_mask: u8,
) -> bool {
    if (hot_slow_mask & HOT_SLOW_SPLIT_ARR) != 0 {
        return false;
    }
    let Some(arr_id) = arr_v.as_heap() else {
        return false;
    };
    if (isa_array_mask & (1u64 << (arr_id.0 & 63))) != 0 {
        return false;
    }
    if sep.is_empty() {
        let mut bytes_buf = [0u8; 512];
        let sl: usize;
        if let Some((b, l)) = str_v.as_small_str() {
            if !b[..l].is_ascii() {
                return false;
            }
            bytes_buf[..l].copy_from_slice(&b[..l]);
            sl = l;
        } else if let Some(sid) = str_v.as_heap() {
            let sgen = heap.slot_gen(sid);
            let cached = *ascii_str_cache;
            let Some(HeapObj::Str(s)) = heap.get(sid) else {
                return false;
            };
            let n = s.len();
            if n > 512 {
                return false;
            }
            if cached != Some((sid, sgen, n)) {
                if !s.is_ascii() {
                    return false;
                }
                *ascii_str_cache = Some((sid, sgen, n));
            }
            bytes_buf[..n].copy_from_slice(s.as_bytes());
            sl = n;
        } else {
            return false;
        }
        let slice = &bytes_buf[..sl];
        let old_vec = if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
            if a.is_empty() {
                a.reserve(sl);
                for &b in slice {
                    a.push(small_str_from_bytes(&[b]));
                }
                return true;
            }
            std::mem::take(a)
        } else {
            return false;
        };
        let mut vec = old_vec;
        for ov in vec.drain(..) {
            if ov.is_heap() {
                heap.release(ov);
            }
        }
        vec.reserve(sl);
        for &b in slice {
            vec.push(small_str_from_bytes(&[b]));
        }
        if let Some(HeapObj::Array(a)) = heap.get_mut(arr_id) {
            *a = vec;
            return true;
        }
        return false;
    }
    let mut sbuf = [0u8; 512];
    let mut ok = false;
    let mut sl = 0usize;
    if let Some((b, l)) = str_v.as_small_str() {
        sbuf[..l].copy_from_slice(&b[..l]);
        sl = l;
        ok = true;
    } else if let Some(sid) = str_v.as_heap() {
        if let Some(HeapObj::Str(s)) = heap.get(sid) {
            if s.len() <= 512 {
                sbuf[..s.len()].copy_from_slice(s.as_bytes());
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
    let bytes = &sbuf[..sl];
    let mut start = 0usize;
    let sep_len = sep.len();
    if prev_len == 0 && sep_len == 1 {
        let sb = sep[0];
        while let Some(rel) = memchr::memchr(sb, &bytes[start..]) {
            let tok_bytes = &bytes[start..start + rel];
            let sv = if tok_bytes.len() <= 6 {
                small_str_from_bytes(tok_bytes)
            } else {
                let tok = utf8_str_or_empty(tok_bytes);
                heap.alloc_str_val(tok)
            };
            vec.push(sv);
            start += rel + 1;
        }
        if start <= sl {
            let tok_bytes = &bytes[start..];
            let sv = if tok_bytes.len() <= 6 {
                small_str_from_bytes(tok_bytes)
            } else {
                let tok = utf8_str_or_empty(tok_bytes);
                heap.alloc_str_val(tok)
            };
            vec.push(sv);
        }
        let empty_v = SMALL_EMPTY;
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
                    vec[out_idx] = small_str_from_bytes(tok_bytes);
                    out_idx += 1;
                    return;
                }
                if let Some(oid) = old.as_heap() {
                    if heap.rc_of(oid) == 1 {
                        if let Some(HeapObj::Str(ref mut s)) = heap.get_mut(oid) {
                            *ascii_str_cache = None;
                            let tok = utf8_str_or_empty(tok_bytes);
                            s.clear();
                            s.push_str(tok);
                            out_idx += 1;
                            return;
                        }
                    }
                }
                if old.is_heap() { heap.release(old); }
                let tok = utf8_str_or_empty(tok_bytes);
                vec[out_idx] = heap.alloc_str_val(tok);
            } else {
                let sv = if tlen <= 6 {
                    small_str_from_bytes(tok_bytes)
                } else {
                    let tok = utf8_str_or_empty(tok_bytes);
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
        let empty_v = SMALL_EMPTY;
        while out_idx > 0 && vec[out_idx - 1] == empty_v {
            out_idx -= 1;
        }
        if out_idx < vec.len() {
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


#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_match_regex_dyn_op(
    sub: &CompiledSub,
    flags_str: u32,
    pat_reg: Reg,
    target: Reg,
    negated: bool,
    scope_saved: bool,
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
    vm_ext_state: &mut HashMap<&'static str, Box<dyn Any>>,
) -> Option<Value> {
    if !sub.const_strs.get(flags_str as usize).map(|s| s.is_empty()).unwrap_or(true) {
        return None;
    }
    let pat_v = regs[pat_reg as usize];
    let rx_id = pat_v.as_ref_target(heap).or_else(|| pat_v.as_heap())?;
    let rx = match heap.get(rx_id) {
        Some(HeapObj::Regex(rx)) => {
            if rx.flags.match_once {
                return None;
            }
            if !rx.flags.global
                && !rx.flags.keep_pos
                && !rx.flags.preserve_match
                && !rx.capture_names.iter().any(|n| n.is_some())
            {
                if let RegexBackend::ExactLiteral(lit) = &rx.backend {
                    let tv = regs[target as usize];
                    let check = |hay: &[u8]| -> bool {
                        hay == lit.as_ref()
                            || (hay.len() == lit.len() + 1
                                && hay[lit.len()] == b'\n'
                                && &hay[..lit.len()] == lit.as_ref())
                    };
                    let hit = if let Some((b, l)) = tv.as_small_str() {
                        Some(check(&b[..l]))
                    } else if let Some(id) = tv.as_heap() {
                        match heap.get(id) {
                            Some(HeapObj::Str(s)) => Some(check(s.as_bytes())),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    if let Some(m) = hit {
                        if m && last_captures.len > 0 {
                            last_captures.clear();
                        }
                        return Some(if m ^ negated { Value::ONE } else { Value::FALSE });
                    }
                }
            }
            if matches!(
                &rx.backend,
                RegexBackend::FastTrailingNl { start_first_bytes: Some(_), .. }
                    | RegexBackend::AsciiFast { start_first_bytes: Some(_), .. }
            ) && !rx.flags.global
                && !rx.flags.match_once
                && !rx.flags.preserve_match
                && !rx.flags.keep_pos
                && !rx.has_code_eval()
                && !rx.pattern.contains("(*")
                && fast_start_first_bytes_reject(rx, regs[target as usize], heap)
            {
                return Some(if negated { Value::ONE } else { Value::FALSE });
            }
            if !scope_saved {
                return None;
            }
            Rc::clone(rx)
        }
        _ => return None,
    };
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
        vm_ext_state,
    )
}

#[inline]
fn regex_needs_default_utf8_flag(rx: &CompiledRegex, is_ascii: Option<bool>) -> bool {
    if rx.flags.is_unicode_u()
        || rx.flags.is_ascii_a()
        || rx.flags.ascii_aa
        || rx.flags.is_locale()
    {
        return false;
    }
    match &rx.backend {
        RegexBackend::Mini(_)
        | RegexBackend::AsciiFast { .. }
        | RegexBackend::FastTrailingNl { .. }
        | RegexBackend::AnchoredToken(_) => {
            is_ascii != Some(true)
                || (rx.pat_flags
                    & (crate::regex_engine::PAT_FLAG_NON_ASCII
                        | crate::regex_engine::PAT_FLAG_HAS_X_OR_N_ESCAPE))
                    != 0
        }
        _ => false,
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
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
    vm_ext_state: &mut HashMap<&'static str, Box<dyn Any>>,
) -> Option<Value> {
    if matches!(
        &rx.backend,
        RegexBackend::FastTrailingNl { start_first_bytes: Some(_), .. }
            | RegexBackend::AsciiFast { start_first_bytes: Some(_), .. }
    ) && !rx.flags.global
        && !rx.flags.match_once
        && !rx.flags.preserve_match
        && !rx.flags.keep_pos
        && !rx.has_code_eval()
        && !rx.pattern.contains("(*")
        && fast_start_first_bytes_reject(rx, regs[target as usize], heap)
    {
        return Some(if negated { Value::ONE } else { Value::FALSE });
    }
    if rx.flags.global && !rx.capture_names.iter().any(|n| n.is_some()) {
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
                        return Some(if matched ^ negated { Value::ONE } else { Value::FALSE });
                    }
                }
            }
        }
        let tv = regs[target as usize];
        let mut sstr_buf = [0u8; 8];
        let text_opt: Option<&str> = if let Some((b, l)) = tv.as_small_str() {
            sstr_buf[..l].copy_from_slice(&b[..l]);
            std::str::from_utf8(&sstr_buf[..l]).ok()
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
            if !matches!(prev_op, Some(Op::LoadArgElem { .. } | Op::LoadCapture { .. })) {
                if regex_needs_default_utf8_flag(rx, known_ascii) {
                    return None;
                }
                if heap.max_heap_bytes != 0
                    && (known_ascii != Some(true) || rx.has_uninit_lazy_ascii_re())
                {
                    return None;
                }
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
                    let (matched, _) = exec_match_scalar_borrowed_hot_inner(
                        rx,
                        text_ref,
                        Some(pos_info),
                        false,
                        last_captures,
                        last_match_pos,
                        pos_map,
                        bytes_capture_locs,
                        known_ascii,
                        Some(vm_ext_state),
                    );
                    return Some(if matched ^ negated { Value::ONE } else { Value::FALSE });
                }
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
                std::str::from_utf8(&sstr_buf[..l]).ok()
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
                std::str::from_utf8(&sstr_buf[..l]).ok()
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
                let ss = utf8_str_or_empty(&sstr_buf[..l]);
                if ss.is_ascii() { Some(ss) } else { None }
            } else if tv.is_inline_int() {
                write_val_fast(tv, heap, &mut sstr_buf)
                    .and_then(|l| std::str::from_utf8(&sstr_buf[..l]).ok())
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
                        slot => &mut slot.insert((re_ptr, re.capture_locations())).1,
                    };
                    let m = re.captures_read(locs_entry, sb).is_some();
                    if m {
                        last_captures.set_bytes_locs(s, ncaps - 1, locs_entry);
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
                std::str::from_utf8(&sstr_buf[..l]).ok()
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
                        last_captures.set_locs(s, ncaps - 1, locs);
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
            let (s_opt, is_ascii) = if let Some((b, l)) = tv.as_small_str() {
                sstr_buf[..l].copy_from_slice(&b[..l]);
                let s = utf8_str_or_empty(&sstr_buf[..l]);
                (Some(s), s.is_ascii())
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
                        (Some(s.as_str()), ok)
                    }
                    _ => (None, false),
                }
            } else {
                (None, false)
            };
            if let Some(s) = s_opt {
                if regex_needs_default_utf8_flag(rx, Some(is_ascii)) {
                    return None;
                }
                if is_ascii && anchored_ascii_prefilter_rejects(rx, s, Some(vm_ext_state)) {
                    return Some(if negated { Value::ONE } else { Value::FALSE });
                }
                if !rx.flags.global && !rx.flags.multiline && is_ascii && rx.pattern == r"^\s*$" {
                    let m = s
                        .as_bytes()
                        .iter()
                        .all(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | 0x0b));
                    if m {
                        last_captures.clear();
                    }
                    return Some(if m ^ negated { Value::ONE } else { Value::FALSE });
                }
                if !rx.flags.global && is_ascii {
                    if heap.max_heap_bytes != 0 && rx.has_uninit_lazy_ascii_re() {
                        return None;
                    }
                    let bytes = s.as_bytes();
                    let bytes_re_opt = match &rx.backend {
                        RegexBackend::FastTrailingNl {
                            re: crate::regex_engine::TrailingNlRe::Bytes(re),
                            ..
                        } if !bytes.ends_with(b"\n") => Some(re),
                        RegexBackend::FastTrailingNl {
                            re: crate::regex_engine::TrailingNlRe::LazyBytes { .. },
                            ..
                        } if !bytes.ends_with(b"\n") => {
                            rx.get_or_upgrade_trailing_nl_bytes_re(bytes.len())
                        }
                        RegexBackend::AsciiFast { .. } => rx.get_or_upgrade_ascii_bytes_re(bytes.len()),
                        _ => None,
                    };
                    if let Some(re) = bytes_re_opt {
                        let ncaps = re.captures_len();
                        let m = if ncaps == 1 {
                            let ok = re.is_match(bytes);
                            if ok {
                                last_captures.clear();
                            }
                            ok
                        } else {
                            let re_ptr = re as *const regex::bytes::Regex as usize;
                            let locs = match &mut *bytes_capture_locs {
                                Some((p, l)) if *p == re_ptr && l.len() == ncaps => l,
                                slot => &mut slot.insert((re_ptr, re.capture_locations())).1,
                            };
                            let ok = re.captures_read(locs, bytes).is_some();
                            if ok {
                                last_captures.set_bytes_locs(s, ncaps - 1, locs);
                            }
                            ok
                        };
                        return Some(if m ^ negated { Value::ONE } else { Value::FALSE });
                    }
                }
                let mut mctx = crate::regex_engine::MatchContext::new()
                    .with_utf8(pos_map.default_match_is_utf8)
                    .with_locale_utf8(pos_map.locale_is_utf8)
                    .with_max_bt_bytes(pos_map.max_bt_bytes);
                let m_opt = rx.find_from_ascii_with_ctx(s, 0, Some(is_ascii), &mut mctx);
                if let Some(err) = mctx.oom_error.take() {
                    pos_map.regex_oom_error = Some(err);
                }
                if mctx.budget.steps_used != 0 {
                    pos_map.regex_steps_added = pos_map
                        .regex_steps_added
                        .saturating_add(mctx.budget.steps_used as u64);
                }
                if let Some(m) = m_opt {
                    if !m.captures.is_empty() {
                        last_captures.set_spans(s, &m.captures);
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
    matched_opt.map(|m| if m ^ negated { Value::ONE } else { Value::FALSE })
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn fast_subst_regex_op(
    rx: &CompiledRegex,
    regs: &mut [Value],
    heap: &mut Heap,
    pos_map: &mut PosTable,
    last_captures: &mut CaptureBuf,
    dst: Reg,
    target_out: Reg,
    target: Reg,
    repl_reg: Reg,
    negated: bool,
    non_destructive: bool,
    max_str_bytes: usize,
) -> bool {
    if rx.pattern.is_empty()
        || (rx.pat_flags & crate::regex_engine::PAT_FLAG_HAS_CAPTURE_NAME) != 0
    {
        return false;
    }
    let tv_in = regs[target as usize];
    let rv_in = regs[repl_reg as usize];
    let mut tbuf = [0u8; 8];
    let mut text_known_ascii: Option<bool> = None;
    let text_opt: Option<&str> = if let Some((b, l)) = tv_in.as_small_str() {
        tbuf[..l].copy_from_slice(&b[..l]);
        std::str::from_utf8(&tbuf[..l]).ok()
    } else if let Some(id) = tv_in.as_heap() {
        match heap.slot(id) {
            Some(slot) => match &slot.obj {
                HeapObj::Str(s) => {
                    if slot.header.ascii_state() == 1 {
                        text_known_ascii = Some(true);
                    }
                    Some(s.as_str())
                }
                _ => None,
            },
            None => None,
        }
    } else {
        None
    };
    let mut rbuf = [0u8; 8];
    let repl_opt: Option<&str> = if let Some((b, l)) = rv_in.as_small_str() {
        rbuf[..l].copy_from_slice(&b[..l]);
        std::str::from_utf8(&rbuf[..l]).ok()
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
    let is_ascii = text_known_ascii.unwrap_or_else(|| text_ref.is_ascii());
    if regex_needs_default_utf8_flag(rx, Some(is_ascii)) {
        return false;
    }
    if heap.max_heap_bytes != 0 && (!is_ascii || rx.has_uninit_lazy_ascii_re()) {
        return false;
    }
    if rx.flags.global && rx.pattern.contains('|') {
        return false;
    }
    let mut mctx = crate::regex_engine::MatchContext::new()
        .with_utf8(pos_map.default_match_is_utf8)
        .with_locale_utf8(pos_map.locale_is_utf8)
        .with_max_bt_bytes(pos_map.max_bt_bytes);
    let res = exec_subst_pure_ctx(
        rx,
        text_ref,
        repl_ref,
        false,
        last_captures,
        None,
        &mut mctx,
        max_str_bytes,
    );
    if let Some(err) = mctx.oom_error.take() {
        pos_map.regex_oom_error = Some(err);
    }
    if mctx.budget.steps_used != 0 {
        pos_map.regex_steps_added = pos_map
            .regex_steps_added
            .saturating_add(mctx.budget.steps_used as u64);
    }
    let Ok((new_text_opt, count, _)) = res else {
        return false;
    };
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
            SMALL_EMPTY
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

#[inline(never)]
fn exec_leaf_method_general(
    heap: &mut Heap,
    tid: GcId,
    leaf: crate::bytecode::LeafMethod,
    arg0_int: Option<i64>,
    max_arr_len: usize,
) -> Option<Value> {
    let leaf_len = leaf.len as usize;
    if heap.max_heap_bytes != 0 {
        return None;
    }
    match heap.get_mut(tid) {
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
                return None;
            }
            let mut out_v = Value::UNDEF;
            for li in 0..leaf_len {
                match leaf.ops[li] {
                    LeafOp::GuardArgGtZero => {
                        let arg_d = arg0_int?;
                        if arg_d <= 0 {
                            out_v = Value::FALSE;
                            break;
                        }
                    }
                    LeafOp::HashInc { key, delta, is_post } => {
                        let old_v = m.try_inc_int(key, None, delta as i64);
                        if let Some(old_i) = old_v.as_inline_int() {
                            out_v = if is_post {
                                old_v
                            } else {
                                Value::from_i48_unchecked(old_i + delta as i64)
                            };
                        } else {
                            return None;
                        }
                    }
                    LeafOp::HashAddArg { key } => {
                        let delta = arg0_int?;
                        let old_v = m.try_inc_int(key, None, delta);
                        if let Some(old_i) = old_v.as_inline_int() {
                            out_v = Value::from_i48_unchecked(old_i + delta);
                        } else {
                            return None;
                        }
                    }
                    LeafOp::HashAddArgOffset { key, offset } => {
                        let delta = arg0_int.and_then(|a| a.checked_add(offset as i64))?;
                        let old_v = m.try_inc_int(key, None, delta);
                        if let Some(old_i) = old_v.as_inline_int() {
                            out_v = Value::from_i48_unchecked(old_i + delta);
                        } else {
                            return None;
                        }
                    }
                    LeafOp::HashGet { key } => {
                        out_v = m.get_by_val(key, "").unwrap_or(Value::UNDEF);
                    }
                    LeafOp::HashGetSum { k1, k2 } => {
                        let i1 = m.get_by_val(k1, "").and_then(|v| v.as_inline_int())?;
                        let i2 = m.get_by_val(k2, "").and_then(|v| v.as_inline_int())?;
                        let s = (i1 as i128) + (i2 as i128);
                        if (INT48_MIN as i128..=INT48_MAX as i128).contains(&s) {
                            out_v = Value::from_i48_unchecked(s as i64);
                        } else {
                            return None;
                        }
                    }
                    LeafOp::ArrayInc { .. } | LeafOp::ArrayAddArg { .. } | LeafOp::ArrayGet { .. } => {
                        return None;
                    }
                }
            }
            Some(out_v)
        }
        Some(HeapObj::Array(arr)) => {
            let mut all_ok = true;
            let mut running: [(u16, i64); 4] = [(0, 0); 4];
            let mut rlen = 0usize;
            for li in 0..leaf_len {
                match leaf.ops[li] {
                    LeafOp::ArrayInc { idx, delta, .. } => {
                        if (idx as usize) >= max_arr_len {
                            all_ok = false;
                            break;
                        }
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
                        if (idx as usize) >= max_arr_len {
                            all_ok = false;
                            break;
                        }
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
                return None;
            }
            let mut out_v = Value::UNDEF;
            for li in 0..leaf_len {
                match leaf.ops[li] {
                    LeafOp::ArrayInc { idx, delta, is_post } => {
                        let ui = idx as usize;
                        if ui >= arr.len() {
                            Vm::try_resize_array(arr, ui + 1, max_arr_len).ok()?;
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
                        let arg_d = arg0_int?;
                        let ui = idx as usize;
                        if ui >= arr.len() {
                            Vm::try_resize_array(arr, ui + 1, max_arr_len).ok()?;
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
        _ => None,
    }
}


#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn exec_match_bytes_global_fast(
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
        Some(Op::Deref { .. })
        | Some(Op::IndexGet { .. })
        | Some(Op::HashGetConst { .. })
        | Some(Op::ArrayGetImm { .. })
        | Some(Op::LoadArgElem { .. })
        | Some(Op::LoadCapture { .. }) => return None,
        _ => PosKey::Local(base + target as usize),
    };
    let sig = if let Some(id) = tv.as_heap() {
        ((heap.slot_gen(id) as u64) << 32) ^ (id.0 as u64) ^ ((sb.len() as u64) << 48)
    } else {
        tv.to_bits()
    };
    let start = match pos_map.get_copied(&pkey) {
        Some((bp, saved_sig)) if saved_sig == sig => bp.min(sb.len()),
        _ => 0,
    };
    if pos_map.zero_width == Some((pkey, start, sig)) {
        return None;
    }
    let matched = if let Some(m) = re.find_at(sb, start) {
        let e = m.end();
        pos_map.insert(pkey, (e, sig));
        if m.start() == e {
            pos_map.zero_width = Some((pkey, e, sig));
        }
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

fn compile_anchored_ascii_filter(pat: &str, extended: bool) -> Option<[u64; 2]> {
    let bytes = pat.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'^' || bytes[bytes.len() - 1] != b'$' {
        return None;
    }
    let body = &bytes[1..bytes.len() - 1];
    let mut allowed = [0u64; 2];
    let mut i = 0usize;
    let mut in_class = false;
    let mut class_start = false;
    let mut prev_ch: Option<u8> = None;
    while i < body.len() {
        let b = body[i];
        if b >= 128 || b == b'\\' {
            return None;
        }
        if in_class {
            if class_start && (b == b'^' || b == b']') {
                return None;
            }
            class_start = false;
            if b == b']' {
                in_class = false;
                prev_ch = None;
                i += 1;
                continue;
            }
            if b == b'-' {
                let Some(lo) = prev_ch else {
                    allowed[(b >> 6) as usize] |= 1u64 << (b & 63);
                    i += 1;
                    continue;
                };
                if i + 1 < body.len() && body[i + 1] != b']' {
                    let hi = body[i + 1];
                    if hi >= 128 || hi == b'\\' || hi < lo {
                        return None;
                    }
                    for c in lo..=hi {
                        allowed[(c >> 6) as usize] |= 1u64 << (c & 63);
                    }
                    prev_ch = None;
                    i += 2;
                    continue;
                }
                allowed[(b >> 6) as usize] |= 1u64 << (b & 63);
                prev_ch = None;
                i += 1;
                continue;
            }
            if b == b'[' && i + 1 < body.len() && body[i + 1] == b':' {
                return None;
            }
            allowed[(b >> 6) as usize] |= 1u64 << (b & 63);
            prev_ch = Some(b);
            i += 1;
            continue;
        }
        if extended {
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if b == b'#' {
                while i < body.len() && body[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
        }
        match b {
            b'.' | b'^' | b'$' => return None,
            b'(' => {
                if i + 1 < body.len() && body[i + 1] == b'?' {
                    if i + 2 >= body.len() || body[i + 2] != b':' {
                        return None;
                    }
                    i += 3;
                } else {
                    i += 1;
                }
            }
            b')' | b'|' | b'+' | b'*' | b'?' => {
                i += 1;
            }
            b'{' => {
                let mut j = i + 1;
                let mut has_digit = false;
                while j < body.len() && body[j].is_ascii_digit() {
                    has_digit = true;
                    j += 1;
                }
                if !has_digit {
                    return None;
                }
                if j < body.len() && body[j] == b',' {
                    j += 1;
                    while j < body.len() && body[j].is_ascii_digit() {
                        j += 1;
                    }
                }
                if j >= body.len() || body[j] != b'}' {
                    return None;
                }
                i = j + 1;
            }
            b'}' => return None,
            b'[' => {
                in_class = true;
                class_start = true;
                prev_ch = None;
                i += 1;
            }
            _ => {
                allowed[(b >> 6) as usize] |= 1u64 << (b & 63);
                i += 1;
            }
        }
    }
    if in_class {
        return None;
    }
    Some(allowed)
}

#[inline(never)]
fn is_maybe_utf8_latin1_heap_key(heap: &Heap, kid: GcId) -> bool {
    heap.slot(kid).is_some_and(|s| {
        let ast = s.header.ascii_state();
        ast == 2
            || s.header.is_utf8()
            || (ast != 1
                && matches!(&s.obj, HeapObj::Str(st) if !st.is_ascii() && !st.as_bytes().iter().any(|&b| b >= 0xC4)))
    })
}

#[inline]
fn fast_start_first_bytes_reject(rx: &CompiledRegex, tv: Value, heap: &Heap) -> bool {
    let fb = match &rx.backend {
        RegexBackend::FastTrailingNl { start_first_bytes: Some(fb), .. }
        | RegexBackend::AsciiFast { start_first_bytes: Some(fb), .. } => fb,
        _ => return false,
    };
    let mut sbuf = [0u8; 8];
    let bytes: &[u8] = if let Some((b, l)) = tv.as_small_str() {
        sbuf[..l].copy_from_slice(&b[..l]);
        &sbuf[..l]
    } else if let Some(id) = tv.as_heap() {
        match heap.get(id) {
            Some(HeapObj::Str(s)) => s.as_bytes(),
            _ => return false,
        }
    } else {
        return false;
    };
    let Some(&b0) = bytes.first() else {
        return true;
    };
    (b0 < 0x80 || !rx.flags.case_insensitive)
        && (fb[(b0 as usize) >> 6] & (1u64 << (b0 & 63))) == 0
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn try_fast_match_regex_with_vars(
    sub: &CompiledSub,
    rx_idx: u16,
    target: Reg,
    negated: bool,
    prev_op: Option<Op>,
    frames: &[CallFrame],
    fidx: usize,
    local_marks_len: usize,
    match_saved_depth: usize,
    regs: &[Value],
    scalar_ic4: &[(SymId, SymId, GcId); 4],
    heap: &mut Heap,
    pos_map: &mut PosTable,
    last_match_pos: &mut usize,
    last_captures: &mut CaptureBuf,
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    pending_match_vars: &mut Option<crate::vm::PendingMatchVars>,
    last_successful_regex: &mut Option<Rc<CompiledRegex>>,
    last_dyn_match_site: &mut Option<(usize, usize)>,
    last_paren_cell: GcId,
    caret_n_cell: GcId,
    capture_arr_id: GcId,
    bytes_capture_locs: &mut Option<(usize, regex::bytes::CaptureLocations)>,
    has_readonly: bool,
) -> Option<Value> {
    if has_readonly {
        return None;
    }
    let Some(Some(rx)) = sub.regexes.get(rx_idx as usize) else {
        return None;
    };
    if rx.flags.match_once
        || rx.flags.preserve_match
        || rx.flags.keep_pos
        || rx.has_code_eval()
        || rx.pattern.contains("(*")
    {
        return None;
    }
    if !rx.flags.global && fast_start_first_bytes_reject(rx, regs[target as usize], heap) {
        return Some(if negated { Value::ONE } else { Value::FALSE });
    }
    let is_space_only = !rx.flags.global
        && !rx.flags.multiline
        && !rx.flags.extended
        && !rx.flags.is_locale()
        && rx.pattern == r"^\s*$";
    if is_space_only {
        let tv = regs[target as usize];
        let mut sbuf = [0u8; 8];
        let s_opt: Option<&str> = if let Some((b, l)) = tv.as_small_str() {
            sbuf[..l].copy_from_slice(&b[..l]);
            std::str::from_utf8(&sbuf[..l]).ok()
        } else if let Some(id) = tv.as_heap() {
            match heap.get(id) {
                Some(HeapObj::Str(s)) => Some(s.as_str()),
                _ => None,
            }
        } else {
            None
        };
        if let Some(text) = s_opt {
            let bytes = text.as_bytes();
            let is_ascii = if tv.is_small_str() {
                text.is_ascii()
            } else if let Some(sid) = tv.as_heap() {
                let sgen = heap.slot_gen(sid);
                let slen = bytes.len();
                if *ascii_str_cache == Some((sid, sgen, slen)) {
                    true
                } else if text.is_ascii() {
                    *ascii_str_cache = Some((sid, sgen, slen));
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if is_ascii {
                let all_ws = bytes
                    .iter()
                    .all(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'));
                if !all_ws {
                    return Some(if negated { Value::ONE } else { Value::FALSE });
                }
            }
        }
    }
    let scope_already_saved = (frames.len() <= 1 && local_marks_len == 0)
        || (((frames.len() << 16) | local_marks_len) <= match_saved_depth);
    if !scope_already_saved {
        return None;
    }
    if !rx.flags.global {
        if let RegexBackend::Literal(finder) = &rx.backend {
            let tv = regs[target as usize];
            let hit_opt = if let Some(id) = tv.as_heap() {
                match heap.get(id) {
                    Some(HeapObj::Str(s)) => {
                        finder.find(s.as_bytes()).map(|p| (p, p + finder.needle().len()))
                    }
                    _ => None,
                }
            } else if let Some((b, l)) = tv.as_small_str() {
                finder.find(&b[..l]).map(|p| (p, p + finder.needle().len()))
            } else {
                None
            };
            let matched = if let Some((ms, me)) = hit_opt {
                *last_dyn_match_site = None;
                if let Some(ref mut pm) = *pending_match_vars {
                    if pm.text_val != tv {
                        let prev = pm.text_val;
                        if tv.is_heap() {
                            heap.retain(tv);
                        }
                        pm.text_val = tv;
                        if prev.is_heap() {
                            heap.release(prev);
                        }
                    }
                    pm.full_span = (ms, me);
                    pm.cap_spans.clear();
                    pm.preserve_match = false;
                } else {
                    if tv.is_heap() {
                        heap.retain(tv);
                    }
                    *pending_match_vars = Some(crate::vm::PendingMatchVars {
                        text_val: tv,
                        full_span: (ms, me),
                        cap_spans: Vec::new(),
                        preserve_match: false,
                    });
                }
                if last_captures.len > 0 {
                    last_captures.clear();
                    if last_paren_cell != GcId(u32::MAX) {
                        heap.cell_set(last_paren_cell, Value::UNDEF);
                    }
                    if caret_n_cell != GcId(u32::MAX) {
                        heap.cell_set(caret_n_cell, Value::UNDEF);
                    }
                    if capture_arr_id != GcId(u32::MAX) {
                        if let Some(HeapObj::Array(a)) = heap.get_mut(capture_arr_id) {
                            let old: Vec<Value> = a.drain(..).collect();
                            for ov in old {
                                if ov.is_heap() {
                                    heap.release(ov);
                                }
                            }
                        }
                    }
                }
                if !last_successful_regex.as_ref().is_some_and(|p| Rc::ptr_eq(p, rx)) {
                    *last_successful_regex = Some(Rc::clone(rx));
                }
                true
            } else {
                tv.is_small_str()
                    || matches!(tv.as_heap().and_then(|id| heap.get(id)), Some(HeapObj::Str(_)))
            };
            if matched {
                return Some(if hit_opt.is_some() ^ negated {
                    Value::ONE
                } else {
                    Value::FALSE
                });
            }
        } else if is_space_only
            && last_paren_cell == GcId(u32::MAX)
            && caret_n_cell == GcId(u32::MAX)
            && capture_arr_id == GcId(u32::MAX)
        {
            let tv = regs[target as usize];
            let mut sbuf = [0u8; 8];
            let s_opt: Option<&str> = if let Some((b, l)) = tv.as_small_str() {
                sbuf[..l].copy_from_slice(&b[..l]);
                std::str::from_utf8(&sbuf[..l]).ok()
            } else if let Some(id) = tv.as_heap() {
                match heap.get(id) {
                    Some(HeapObj::Str(s)) => Some(s.as_str()),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(text) = s_opt {
                let bytes = text.as_bytes();
                let is_ascii = if tv.is_small_str() {
                    text.is_ascii()
                } else if let Some(sid) = tv.as_heap() {
                    let sgen = heap.slot_gen(sid);
                    *ascii_str_cache == Some((sid, sgen, bytes.len()))
                } else {
                    false
                };
                if is_ascii
                    && bytes
                        .iter()
                        .all(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'))
                {
                    let blen = bytes.len();
                    *last_dyn_match_site = None;
                    if let Some(ref mut pm) = *pending_match_vars {
                        if pm.text_val != tv {
                            let prev = pm.text_val;
                            if tv.is_heap() {
                                heap.retain(tv);
                            }
                            pm.text_val = tv;
                            if prev.is_heap() {
                                heap.release(prev);
                            }
                        }
                        pm.full_span = (0, blen);
                        pm.cap_spans.clear();
                        pm.preserve_match = false;
                    } else {
                        if tv.is_heap() {
                            heap.retain(tv);
                        }
                        *pending_match_vars = Some(crate::vm::PendingMatchVars {
                            text_val: tv,
                            full_span: (0, blen),
                            cap_spans: Vec::new(),
                            preserve_match: false,
                        });
                    }
                    if last_captures.len > 0 {
                        last_captures.clear();
                    }
                    if !last_successful_regex.as_ref().is_some_and(|p| Rc::ptr_eq(p, rx)) {
                        *last_successful_regex = Some(Rc::clone(rx));
                    }
                    return Some(if !negated { Value::ONE } else { Value::FALSE });
                }
            }
        } else if last_paren_cell == GcId(u32::MAX)
            && caret_n_cell == GcId(u32::MAX)
            && capture_arr_id == GcId(u32::MAX)
            && rx.capture_names.iter().all(|n| n.is_none())
        {
            let tv = regs[target as usize];
            let mut sbuf = [0u8; 8];
            let s_opt: Option<&str> = if let Some((b, l)) = tv.as_small_str() {
                sbuf[..l].copy_from_slice(&b[..l]);
                std::str::from_utf8(&sbuf[..l]).ok()
            } else if let Some(id) = tv.as_heap() {
                match heap.get(id) {
                    Some(HeapObj::Str(s)) => Some(s.as_str()),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(text) = s_opt {
                let bytes = text.as_bytes();
                if heap.max_heap_bytes != 0 && rx.has_uninit_lazy_ascii_re() {
                    return None;
                }
                let is_trailing_nl = matches!(&rx.backend, RegexBackend::FastTrailingNl { .. });
                let bytes_re_opt = if is_trailing_nl && bytes.ends_with(b"\n") {
                    None
                } else {
                    match &rx.backend {
                        RegexBackend::FastTrailingNl {
                            re: crate::regex_engine::TrailingNlRe::Bytes(re),
                            ..
                        } => Some(re),
                        RegexBackend::FastTrailingNl {
                            re: crate::regex_engine::TrailingNlRe::LazyBytes { .. },
                            ..
                        } => rx.get_or_upgrade_trailing_nl_bytes_re(bytes.len()),
                        RegexBackend::AsciiFast { .. } => rx.get_or_upgrade_ascii_bytes_re(bytes.len()),
                        _ => None,
                    }
                };
                if let Some(re) = bytes_re_opt {
                    let is_ascii = if tv.is_small_str() {
                        text.is_ascii()
                    } else if let Some(sid) = tv.as_heap() {
                        let sgen = heap.slot_gen(sid);
                        let slen = bytes.len();
                        if *ascii_str_cache == Some((sid, sgen, slen)) {
                            true
                        } else if text.is_ascii() {
                            *ascii_str_cache = Some((sid, sgen, slen));
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if is_ascii {
                        let ncaps = re.captures_len();
                        let re_ptr = re as *const regex::bytes::Regex as usize;
                        let locs = match bytes_capture_locs {
                            Some((p, l)) if *p == re_ptr && l.len() == ncaps => l,
                            slot => &mut slot.insert((re_ptr, re.capture_locations())).1,
                        };
                        let Some(m) = re.captures_read_at(locs, bytes, 0) else {
                            return Some(if negated { Value::ONE } else { Value::FALSE });
                        };
                        let (ms, me) = (m.start(), m.end());
                        let nc = ncaps.saturating_sub(1);
                        last_captures.set_bytes_locs(text, nc, locs);
                        *last_dyn_match_site = None;
                        if let Some(ref mut pm) = *pending_match_vars {
                            if pm.text_val != tv {
                                let prev = pm.text_val;
                                if tv.is_heap() {
                                    heap.retain(tv);
                                }
                                pm.text_val = tv;
                                if prev.is_heap() {
                                    heap.release(prev);
                                }
                            }
                            pm.full_span = (ms, me);
                            pm.cap_spans.clear();
                            for i in 1..ncaps {
                                pm.cap_spans.push(locs.get(i));
                            }
                            pm.preserve_match = false;
                        } else {
                            if tv.is_heap() {
                                heap.retain(tv);
                            }
                            let mut cap_spans = Vec::with_capacity(nc);
                            for i in 1..ncaps {
                                cap_spans.push(locs.get(i));
                            }
                            *pending_match_vars = Some(crate::vm::PendingMatchVars {
                                text_val: tv,
                                full_span: (ms, me),
                                cap_spans,
                                preserve_match: false,
                            });
                        }
                        if !last_successful_regex.as_ref().is_some_and(|p| Rc::ptr_eq(p, rx)) {
                            *last_successful_regex = Some(Rc::clone(rx));
                        }
                        return Some(if !negated { Value::ONE } else { Value::FALSE });
                    }
                }
            }
        }
        return None;
    }
    if rx.pattern == "(.)"
        && !rx.flags.case_insensitive
        && !rx.flags.extended
        && !rx.has_g_anchor()
        && last_paren_cell != GcId(u32::MAX)
        && caret_n_cell != GcId(u32::MAX)
        && capture_arr_id != GcId(u32::MAX)
        && matches!(heap.get(last_paren_cell), Some(HeapObj::ScalarCell(_)))
        && matches!(heap.get(caret_n_cell), Some(HeapObj::ScalarCell(_)))
        && matches!(heap.get(capture_arr_id), Some(HeapObj::Array(_)))
        && !matches!(
            prev_op,
            Some(
                Op::LoadArgElem { .. }
                    | Op::LoadCapture { .. }
                    | Op::CallNamed { .. }
                    | Op::CallValue { .. }
                    | Op::CallMethod { .. }
                    | Op::CallMethodDyn { .. }
            )
        )
    {
        let tv = regs[target as usize];
        let mut sbuf = [0u8; 8];
        let text_opt: Option<&str> = if let Some((b, l)) = tv.as_small_str() {
            sbuf[..l].copy_from_slice(&b[..l]);
            std::str::from_utf8(&sbuf[..l]).ok()
        } else if let Some(id) = tv.as_heap() {
            match heap.get(id) {
                Some(HeapObj::Str(s)) => Some(s.as_str()),
                _ => None,
            }
        } else {
            None
        };
        if let Some(text_ref) = text_opt {
            let is_ascii = if tv.is_small_str() {
                text_ref.is_ascii()
            } else if let Some(sid) = tv.as_heap() {
                let sgen = heap.slot_gen(sid);
                let slen = text_ref.len();
                if *ascii_str_cache == Some((sid, sgen, slen)) {
                    true
                } else if text_ref.is_ascii() {
                    *ascii_str_cache = Some((sid, sgen, slen));
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if let Some((pkey, sig)) = resolve_fast_pos_key(
                prev_op,
                regs,
                frames[fidx].base_reg,
                target,
                tv,
                text_ref.len(),
                &frames[fidx].upvalues,
                scalar_ic4,
                heap,
            ) {
                let start = match pos_map.get_copied(&pkey) {
                    Some((bp, saved_sig)) if saved_sig == sig => bp.min(text_ref.len()),
                    _ => 0,
                };
                let bytes = text_ref.as_bytes();
                let mut s = start;
                if !rx.flags.singleline {
                    while s < bytes.len() && bytes[s] == b'\n' {
                        s += 1;
                    }
                }
                let hit = if s < bytes.len() {
                    let b0 = bytes[s];
                    if !is_ascii && !rx.flags.is_unicode_u() && b0 >= 0x80 && b0 < 0xC4 {
                        None
                    } else {
                        let ch_len = if is_ascii || b0 < 0x80 {
                            1
                        } else {
                            text_ref[s..].chars().next().map_or(1, char::len_utf8)
                        };
                        let e = s + ch_len;
                        let cap_slice = &text_ref[s..e];
                        if let Some(cv) = Value::from_small_str(cap_slice) {
                            pos_map.insert(pkey, (e, sig));
                            *last_match_pos = e;
                            *last_dyn_match_site = None;
                            last_captures.set_len(1);
                            set_capture_in_place(last_captures, 0, Some(cap_slice));
                            heap.cell_set(last_paren_cell, cv);
                            heap.cell_set(caret_n_cell, cv);
                            let mut old_arr_val = Value::UNDEF;
                            if let Some(HeapObj::Array(a)) = heap.get_mut(capture_arr_id) {
                                if a.is_empty() {
                                    a.push(cv);
                                } else {
                                    old_arr_val = std::mem::replace(&mut a[0], cv);
                                    if a.len() > 1 {
                                        let extra: Vec<Value> = a.drain(1..).collect();
                                        for ov in extra {
                                            if ov.is_heap() {
                                                heap.release(ov);
                                            }
                                        }
                                    }
                                }
                            }
                            if old_arr_val.is_heap() {
                                heap.release(old_arr_val);
                            }
                            if let Some(ref mut pm) = *pending_match_vars {
                                if pm.text_val != tv {
                                    let prev = pm.text_val;
                                    if tv.is_heap() {
                                        heap.retain(tv);
                                    }
                                    pm.text_val = tv;
                                    if prev.is_heap() {
                                        heap.release(prev);
                                    }
                                }
                                pm.full_span = (s, e);
                                pm.cap_spans.clear();
                                pm.cap_spans.push(Some((s, e)));
                                pm.preserve_match = false;
                            } else {
                                if tv.is_heap() {
                                    heap.retain(tv);
                                }
                                *pending_match_vars = Some(crate::vm::PendingMatchVars {
                                    text_val: tv,
                                    full_span: (s, e),
                                    cap_spans: vec![Some((s, e))],
                                    preserve_match: false,
                                });
                            }
                            if !last_successful_regex.as_ref().is_some_and(|p| Rc::ptr_eq(p, rx)) {
                                *last_successful_regex = Some(Rc::clone(rx));
                            }
                            Some(true)
                        } else {
                            None
                        }
                    }
                } else {
                    pos_map.remove(&pkey);
                    *last_match_pos = 0;
                    Some(false)
                };
                if let Some(m) = hit {
                    return Some(if m ^ negated {
                        Value::ONE
                    } else {
                        Value::FALSE
                    });
                }
            }
        }
    }
    None
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn try_fast_match_regex_dyn_with_vars(
    sub: &CompiledSub,
    flags_str: u32,
    pat_reg: Reg,
    target: Reg,
    negated: bool,
    func_id: usize,
    site_ip: usize,
    regs: &[Value],
    heap: &Heap,
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    last_dyn_match_site: Option<(usize, usize)>,
    vm_ext_state: &mut HashMap<&'static str, Box<dyn Any>>,
) -> Option<Value> {
    if last_dyn_match_site == Some((func_id, site_ip))
        || !sub.const_strs.get(flags_str as usize).is_some_and(|s| s.is_empty())
    {
        return None;
    }
    let pat_v = regs[pat_reg as usize];
    let rx_id = pat_v.as_ref_target(heap).or_else(|| pat_v.as_heap())?;
    let Some(HeapObj::Regex(rx)) = heap.get(rx_id) else {
        return None;
    };
    if rx.flags.match_once || rx.flags.global || rx.flags.keep_pos || rx.has_code_eval() {
        return None;
    }
    let tv = regs[target as usize];
    let mut sbuf = [0u8; 8];
    let s_opt = if let Some((b, l)) = tv.as_small_str() {
        sbuf[..l].copy_from_slice(&b[..l]);
        let s = utf8_str_or_empty(&sbuf[..l]);
        if s.is_ascii() { Some(s) } else { None }
    } else if let Some(sid) = tv.as_heap() {
        match heap.get(sid) {
            Some(HeapObj::Str(s)) => {
                let sgen = heap.slot_gen(sid);
                let slen = s.len();
                if *ascii_str_cache == Some((sid, sgen, slen)) {
                    Some(s.as_str())
                } else if s.is_ascii() {
                    *ascii_str_cache = Some((sid, sgen, slen));
                    Some(s.as_str())
                } else {
                    None
                }
            }
            _ => None,
        }
    } else {
        None
    };
    if let Some(s) = s_opt {
        if anchored_ascii_prefilter_rejects(rx, s, Some(vm_ext_state)) {
            return Some(if negated { Value::ONE } else { Value::FALSE });
        }
    }
    None
}

#[inline(never)]
fn anchored_ascii_prefilter_rejects(
    rx: &CompiledRegex,
    text: &str,
    vm_ext_state: Option<&mut HashMap<&'static str, Box<dyn Any>>>,
) -> bool {
    if rx.flags.global
        || rx.flags.multiline
        || rx.flags.case_insensitive
        || rx.flags.keep_pos
        || rx.has_code_eval()
        || rx.pattern.len() < 2
    {
        return false;
    }
    let pat = rx.pattern.as_str();
    let pb = pat.as_bytes();
    if pb[0] != b'^' || pb[pb.len() - 1] != b'$' {
        return false;
    }
    let allowed_opt = if let Some(ext) = vm_ext_state {
        let cache = ext_filter_cache_mut(ext);
        if let Some((ref cached_pat, cached_ext, cached_allowed)) = cache.entry {
            if cached_ext == rx.flags.extended && cached_pat == pat {
                cached_allowed
            } else {
                let computed = compile_anchored_ascii_filter(pat, rx.flags.extended);
                cache.entry = Some((pat.to_owned(), rx.flags.extended, computed));
                computed
            }
        } else {
            let computed = compile_anchored_ascii_filter(pat, rx.flags.extended);
            cache.entry = Some((pat.to_owned(), rx.flags.extended, computed));
            computed
        }
    } else {
        compile_anchored_ascii_filter(pat, rx.flags.extended)
    };
    let Some(allowed) = allowed_opt else {
        return false;
    };
    let hay = text.as_bytes();
    let check_bytes = if hay.last() == Some(&b'\n') {
        &hay[..hay.len() - 1]
    } else {
        hay
    };
    for &b in check_bytes {
        if b >= 128 || ((allowed[(b >> 6) as usize] >> (b & 63)) & 1) == 0 {
            return true;
        }
    }
    false
}

#[inline(never)]
pub fn exec_match_scalar_borrowed_hot(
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
    exec_match_scalar_borrowed_hot_inner(
        rx,
        text,
        pos_info,
        uses_match_vars,
        last_captures,
        last_match_pos,
        pos_map,
        bytes_capture_locs,
        known_ascii,
        None,
    )
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn exec_match_scalar_borrowed_hot_inner(
    rx: &CompiledRegex,
    text: &str,
    pos_info: Option<(PosKey, u64)>,
    uses_match_vars: bool,
    last_captures: &mut CaptureBuf,
    last_match_pos: &mut usize,
    pos_map: &mut PosTable,
    bytes_capture_locs: &mut Option<(usize, regex::bytes::CaptureLocations)>,
    known_ascii: Option<bool>,
    vm_ext_state: Option<&mut HashMap<&'static str, Box<dyn Any>>>,
) -> (bool, Option<MatchInfo>) {
    let has_floating_g = rx.has_g_anchor() && matches!(&rx.backend, crate::regex_engine::RegexBackend::Mini(_));
    let has_any_g = rx.has_g_anchor() || matches!(&rx.backend, crate::regex_engine::RegexBackend::AnchoredGMini(_));
    let start = if rx.flags.global || (!pos_map.is_empty() && has_any_g) {
        if let Some((k, sig)) = pos_info {
            match pos_map.get_copied(&k) {
                Some((bp, saved_sig)) if saved_sig == sig => bp.min(text.len()),
                _ => 0,
            }
        } else {
            (*last_match_pos).min(text.len())
        }
    } else {
        0
    };

    let mut matched_span: Option<(usize, usize)> = None;
    let mut named_out: Vec<(String, usize)> = Vec::new();
    let mut handled = false;

    let mut cap_spans_out: Vec<Option<(usize, usize)>> = Vec::new();
    let zw_retry = rx.flags.global
        && pos_info.is_some_and(|(k, sig)| pos_map.zero_width == Some((k, start, sig)));
    let strict_g_zw = zw_retry && has_any_g && !has_floating_g;
    if zw_retry && !strict_g_zw {
        handled = true;
        let m_opt = if pos_map.g_budget.is_exhausted() {
            None
        } else {
            let steps_before = pos_map.g_budget.steps_used;
            let mut mctx = crate::regex_engine::MatchContext::new()
                .with_utf8(pos_map.default_match_is_utf8)
                .with_locale_utf8(pos_map.locale_is_utf8)
                .with_max_bt_bytes(pos_map.max_bt_bytes)
                .with_budget(std::mem::take(&mut pos_map.g_budget));
            let res = crate::vm::find_global_nonempty_retry_cold_ctx(
                rx,
                text,
                start,
                known_ascii,
                &mut mctx,
            );
            let steps_delta = mctx.budget.steps_used.saturating_sub(steps_before);
            pos_map.g_budget = mctx.budget;
            if let Some(err) = mctx.oom_error.take() {
                pos_map.regex_oom_error = Some(err);
            }
            if steps_delta != 0 {
                pos_map.regex_steps_added = pos_map
                    .regex_steps_added
                    .saturating_add(steps_delta as u64);
            }
            if mctx.fallback_bytes_added != 0 {
                pos_map.lazy_regex_bytes_added = pos_map
                    .lazy_regex_bytes_added
                    .saturating_add(mctx.fallback_bytes_added);
            }
            if let Some(mk) = mctx.regmark.take() {
                pos_map.last_regmark = Some(mk);
            }
            if let Some(err) = mctx.failed_regerror.take() {
                pos_map.last_regerror = Some(err);
            }
            if let Some(lc) = mctx.last_closed_capture.take() {
                pos_map.last_closed_capture = Some(lc);
            }
            res
        };
        if let Some(m) = m_opt {
            last_captures.set_spans(text, &m.captures);
            if uses_match_vars {
                cap_spans_out = m.captures;
            }
            named_out = m.named;
            matched_span = Some(m.full_span);
        }
    } else if !uses_match_vars {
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
                        if !strict_g_zw || pos > start {
                            last_captures.clear();
                            matched_span = Some((start, pos));
                        }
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
                                for i in 0..nc {
                                    if let Some((ci, cs, ce)) = cap_opt {
                                        if ci == i {
                                            set_capture_in_place(
                                                last_captures,
                                                i,
                                                Some(&text[cs..ce]),
                                            );
                                            continue;
                                        }
                                    }
                                    set_capture_in_place(last_captures, i, None);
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
        crate::regex_engine::RegexBackend::LiteralG(lit) => {
            handled = true;
            let hay = text.as_bytes();
            let hit = if lit.len() == 1 {
                start < hay.len() && hay[start] == lit[0]
            } else {
                hay[start..].starts_with(lit)
            };
            if hit {
                last_captures.clear();
                matched_span = Some((start, start + lit.len()));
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
                        last_captures.set_bytes_locs_offset(text, start, nc, loc);
                        for (idx, name_opt) in rx.capture_names.iter().enumerate() {
                            if let Some(ref name) = name_opt {
                                named_out.push((name.clone(), idx));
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
                    Some((p, l)) if *p == re_ptr && l.len() == ncaps => l,
                    slot => &mut slot.insert((re_ptr, re.capture_locations())).1,
                };
                if let Some(m) = re.captures_read_at(locs, bytes, start) {
                    let nc = ncaps.saturating_sub(1);
                    last_captures.set_bytes_locs(text, nc, locs);
                    for (idx, name_opt) in rx.capture_names.iter().enumerate() {
                        if let Some(ref name) = name_opt {
                            named_out.push((name.clone(), idx));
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
                    last_captures.set_locs(text, nc, locs);
                    for (idx, name_opt) in rx.capture_names.iter().enumerate() {
                        if let Some(ref name) = name_opt {
                            named_out.push((name.clone(), idx));
                        }
                    }
                    matched_span = Some((m.start(), m.end()));
                }
            }
        }
        crate::regex_engine::RegexBackend::FastTrailingNl {
            re,
            unicode_norm,
            start_first_bytes,
            ..
        } if !rx.flags.global
            && !text.ends_with('\n')
            && (unicode_norm.is_none() || known_ascii.unwrap_or_else(|| text.is_ascii())) =>
        {
            let skip = if start == 0 {
                if let Some(fb) = start_first_bytes {
                    let bytes = text.as_bytes();
                    bytes.is_empty()
                        || (bytes[0] < 0x80
                            && (fb[(bytes[0] as usize) >> 6] & (1u64 << (bytes[0] & 63))) == 0)
                } else {
                    false
                }
            } else {
                false
            };
            if skip {
                handled = true;
            } else {
            match re {
                crate::regex_engine::TrailingNlRe::Str(re) => {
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
                            last_captures.set_locs(text, nc, locs);
                            for (idx, name_opt) in rx.capture_names.iter().enumerate() {
                                if let Some(ref name) = name_opt {
                                    named_out.push((name.clone(), idx));
                                }
                            }
                            matched_span = Some((m.start(), m.end()));
                        }
                    }
                }
                crate::regex_engine::TrailingNlRe::Bytes(_)
                | crate::regex_engine::TrailingNlRe::LazyBytes { .. } => {
                    if let Some(re) = rx.get_or_upgrade_trailing_nl_bytes_re_tracked(
                        0,
                        &mut pos_map.lazy_regex_bytes_added,
                    ) {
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
                            Some((p, l)) if *p == re_ptr && l.len() == ncaps => l,
                            slot => &mut slot.insert((re_ptr, re.capture_locations())).1,
                        };
                        if let Some(m) = re.captures_read_at(locs, bytes, start) {
                            let nc = ncaps.saturating_sub(1);
                            last_captures.set_bytes_locs(text, nc, locs);
                            for (idx, name_opt) in rx.capture_names.iter().enumerate() {
                                if let Some(ref name) = name_opt {
                                    named_out.push((name.clone(), idx));
                                }
                            }
                            matched_span = Some((m.start(), m.end()));
                        }
                    }
                    }
                }
            }
            }
        }
        crate::regex_engine::RegexBackend::AsciiFast {
            start_first_bytes, ..
        } if known_ascii.unwrap_or_else(|| text.is_ascii()) => {
            if !rx.flags.global && start == 0 {
                if let Some(fb) = start_first_bytes {
                    let bytes = text.as_bytes();
                    if bytes.is_empty()
                        || (fb[(bytes[0] as usize) >> 6] & (1u64 << (bytes[0] & 63))) == 0
                    {
                        handled = true;
                    }
                }
            }
            if !handled {
                if let Some(re) = rx.get_or_upgrade_ascii_bytes_re_tracked(
                    0,
                    &mut pos_map.lazy_regex_bytes_added,
                ) {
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
                            Some((p, l)) if *p == re_ptr && l.len() == ncaps => l,
                            slot => &mut slot.insert((re_ptr, re.capture_locations())).1,
                        };
                        if let Some(m) = re.captures_read_at(locs, bytes, start) {
                            let nc = ncaps.saturating_sub(1);
                            last_captures.set_bytes_locs(text, nc, locs);
                            for (idx, name_opt) in rx.capture_names.iter().enumerate() {
                                if let Some(ref name) = name_opt {
                                    named_out.push((name.clone(), idx));
                                }
                            }
                            matched_span = Some((m.start(), m.end()));
                        }
                    }
                }
            }
        }
        _ => {}
        }
    }

    if !handled
        && !zw_retry
        && rx.flags.global
        && rx.pattern == "(.)"
        && !rx.flags.case_insensitive
        && !rx.flags.extended
        && !rx.has_g_anchor()
        && !Vm::has_malformed_utf8_strs()
        && (known_ascii == Some(true)
            || rx.flags.is_unicode_u()
            || crate::vm::default_match_is_utf8_hint())
    {
        handled = true;
        let bytes = text.as_bytes();
        let mut s = start;
        if !rx.flags.singleline {
            while s < bytes.len() && bytes[s] == b'\n' {
                s += 1;
            }
        }
        if s < bytes.len() {
            let ch_len = if known_ascii == Some(true) || bytes[s] < 0x80 {
                1
            } else {
                text[s..].chars().next().map_or(1, char::len_utf8)
            };
            let e = s + ch_len;
            last_captures.set_len(1);
            set_capture_in_place(last_captures, 0, Some(&text[s..e]));
            crate::vm::set_fast_dot_closed_capture(Some(0));
            if uses_match_vars {
                cap_spans_out.push(Some((s, e)));
            }
            matched_span = Some((s, e));
        }
    }

    if !handled
        && !zw_retry
        && known_ascii.unwrap_or_else(|| text.is_ascii())
        && anchored_ascii_prefilter_rejects(rx, text, vm_ext_state)
    {
        handled = true;
    }

    if !handled {
        if !rx.flags.global || (start == 0 && !zw_retry) {
            pos_map.g_budget.reset();
        }
        let m_opt = if pos_map.g_budget.is_exhausted() {
            None
        } else {
            let steps_before = pos_map.g_budget.steps_used;
            let mut mctx = crate::regex_engine::MatchContext::new()
                .with_utf8(pos_map.default_match_is_utf8)
                .with_locale_utf8(pos_map.locale_is_utf8)
                .with_max_bt_bytes(pos_map.max_bt_bytes)
                .with_budget(std::mem::take(&mut pos_map.g_budget));
            let res = if has_floating_g {
                rx.find_from_with_gpos_ctx(text, 0, start, known_ascii, &mut mctx)
            } else {
                rx.find_from_ascii_with_ctx(text, start, known_ascii, &mut mctx)
            };
            let steps_delta = mctx.budget.steps_used.saturating_sub(steps_before);
            pos_map.g_budget = mctx.budget;
            if let Some(err) = mctx.oom_error.take() {
                pos_map.regex_oom_error = Some(err);
            }
            if steps_delta != 0 {
                pos_map.regex_steps_added = pos_map
                    .regex_steps_added
                    .saturating_add(steps_delta as u64);
            }
            if mctx.fallback_bytes_added != 0 {
                pos_map.lazy_regex_bytes_added = pos_map
                    .lazy_regex_bytes_added
                    .saturating_add(mctx.fallback_bytes_added);
            }
            if let Some(mk) = mctx.regmark.take() {
                pos_map.last_regmark = Some(mk);
            }
            if let Some(err) = mctx.failed_regerror.take() {
                pos_map.last_regerror = Some(err);
            }
            if let Some(lc) = mctx.last_closed_capture.take() {
                pos_map.last_closed_capture = Some(lc);
            }
            res
        };
        if let Some(m) = m_opt {
            last_captures.set_spans(text, &m.captures);
            if uses_match_vars {
                cap_spans_out = m.captures;
            }
            named_out = m.named;
            matched_span = Some(m.full_span);
        }
    }

    if strict_g_zw {
        if let Some((s, e)) = matched_span {
            if s == e || e <= start {
                matched_span = None;
                let m_opt = if pos_map.g_budget.is_exhausted() {
                    None
                } else {
                    let steps_before = pos_map.g_budget.steps_used;
                    let mut mctx = crate::regex_engine::MatchContext::new()
                        .with_utf8(pos_map.default_match_is_utf8)
                        .with_locale_utf8(pos_map.locale_is_utf8)
                        .with_max_bt_bytes(pos_map.max_bt_bytes)
                        .with_budget(std::mem::take(&mut pos_map.g_budget));
                    let res = crate::vm::find_nonempty_at_cold_ctx(rx, text, start, &mut mctx);
                    let steps_delta = mctx.budget.steps_used.saturating_sub(steps_before);
                    pos_map.g_budget = mctx.budget;
                    if let Some(err) = mctx.oom_error.take() {
                        pos_map.regex_oom_error = Some(err);
                    }
                    if steps_delta != 0 {
                        pos_map.regex_steps_added = pos_map
                            .regex_steps_added
                            .saturating_add(steps_delta as u64);
                    }
                    if mctx.fallback_bytes_added != 0 {
                        pos_map.lazy_regex_bytes_added = pos_map
                            .lazy_regex_bytes_added
                            .saturating_add(mctx.fallback_bytes_added);
                    }
                    res
                };
                if let Some(m) = m_opt {
                    last_captures.set_spans(text, &m.captures);
                    if uses_match_vars {
                        cap_spans_out = m.captures;
                    }
                    named_out = m.named;
                    matched_span = Some(m.full_span);
                }
            }
        }
    }

    if let Some((s, e)) = matched_span {
        pos_map.capture_gen = pos_map.capture_gen.wrapping_add(1);
        if rx.flags.global {
            if let Some((k, sig)) = pos_info {
                pos_map.insert(k, (e, sig));
                if s == e || e <= start {
                    pos_map.zero_width = Some((k, e, sig));
                }
            }
            *last_match_pos = e;
        }
        let info = if uses_match_vars || !named_out.is_empty() {
            let lazy_span = if uses_match_vars {
                Some(((s, e), cap_spans_out))
            } else {
                None
            };
            Some(MatchInfo {
                amp_vars: None,
                named: named_out,
                offsets: None,
                lazy_span,
                preserve_match: rx.flags.preserve_match,
            })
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


#[inline(never)]
pub fn undo_is_underscore_only(local_undo: &[LocalUndo], mark: usize) -> bool {
    local_undo[mark..].iter().all(|u| {
        matches!(
            u,
            LocalUndo::GlobalScalar {
                pkg: SymId::MAIN,
                name: SymId::UNDERSCORE,
                old_pos: None,
                ..
            }
        )
    })
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub fn fast_load_args_to_array<S: BuildHasher>(
    ops: &[Op],
    ip: usize,
    ops_len: usize,
    dst: Reg,
    regs: &[Value],
    arg_stack: &[Value],
    ab: usize,
    al: usize,
    isa_array_mask: u64,
    readonly_ids: &HashMap<GcId, u32, S>,
    heap: &mut Heap,
) -> bool {
    if ip + 2 >= ops_len {
        return false;
    }
    let (Op::ArrayToList { arr }, Op::AssignListToArray { dst: target_arr }) = (ops[ip], ops[ip + 1]) else {
        return false;
    };
    if arr != dst || target_arr == dst {
        return false;
    }
    let dst_overwritten = match ops[ip + 2] {
        Op::NewHash { dst: d }
        | Op::NewArray { dst: d }
        | Op::LoadConst { dst: d, .. }
        | Op::LoadUndef { dst: d }
        | Op::LoadStr { dst: d, .. }
        | Op::LoadVStr { dst: d, .. }
        | Op::ClearReg { reg: d } => d == dst,
        _ => false,
    };
    if !dst_overwritten {
        return false;
    }
    let Some(tid) = regs[target_arr as usize]
        .as_ref_target(heap)
        .or_else(|| regs[target_arr as usize].as_heap())
    else {
        return false;
    };
    if (isa_array_mask & (1u64 << (tid.0 & 63))) != 0
        || (!readonly_ids.is_empty() && readonly_ids.get(&tid).copied() == Some(heap.slot_gen(tid)))
    {
        return false;
    }
    let slice = &arg_stack[ab..ab + al];
    let mut old_elems = Vec::new();
    let ok = if let Some(HeapObj::Array(a)) = heap.get_mut(tid) {
        if !a.is_empty() {
            old_elems = std::mem::take(a);
        }
        a.extend_from_slice(slice);
        true
    } else {
        false
    };
    if !ok {
        return false;
    }
    for &v in slice {
        if v.is_heap() {
            heap.retain(v);
        }
    }
    for old in old_elems {
        if old.is_heap() {
            heap.release(old);
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn fast_load_arg_elem_to_list(
    ops: &[Op],
    ip: usize,
    ops_len: usize,
    dst: Reg,
    sub: &CompiledSub,
    regs: &[Value],
    arg_stack: &[Value],
    ab: usize,
    al: usize,
    list_buf: &mut Vec<Value>,
    heap: &mut Heap,
) -> bool {
    if ip + 1 >= ops_len {
        return false;
    }
    let idx_val = match (ops[ip], ops[ip + 1]) {
        (
            Op::LoadConst { dst: k, idx },
            Op::PushLvalueElem { target, key, is_hash: false, for_sub_call: true },
        ) if target == dst && key == k && k != dst && k != Reg::MAX => sub.const_vals[idx as usize],
        (
            Op::Move { dst: k, src },
            Op::PushLvalueElem { target, key, is_hash: false, for_sub_call: true },
        ) if target == dst && key == k && k != dst && k != Reg::MAX => regs[src as usize],
        _ => return false,
    };
    let Some(mut idx) = idx_val.as_inline_int() else {
        return false;
    };
    if idx < 0 {
        idx += al as i64;
    }
    let mut v = if idx >= 0 && (idx as usize) < al {
        arg_stack[ab + idx as usize]
    } else {
        Value::UNDEF
    };
    if let Some(id) = v.as_heap() {
        match heap.get(id) {
            Some(HeapObj::LvalueSubstr { .. }) => return false,
            Some(HeapObj::LvalueElem { .. }) => {
                let Some(dv) = fast_deref_lvalue_elem(heap, id) else {
                    return false;
                };
                v = dv;
            }
            _ => {}
        }
    }
    if v.is_heap() {
        heap.retain(v);
    }
    list_buf.push(v);
    true
}

#[inline(never)]
pub fn restore_underscore_undo(
    heap: &mut Heap,
    local_undo: &mut Vec<LocalUndo>,
    mark: usize,
    underscore_cell: GcId,
) {
    while local_undo.len() > mark {
        if let Some(LocalUndo::GlobalScalar { old, .. }) = local_undo.pop() {
            heap.cell_set(underscore_cell, old);
            if old.is_heap() {
                heap.release(old);
            }
        }
    }
}

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_boot,regular,pure_instructions")]
pub fn return_set_list_buf_val(heap: &mut Heap, list_buf: &mut Vec<Value>, ops: &[Op], cur_ip: usize, v: Value) {
    if !list_buf.is_empty() && return_preceded_by_list_emit(ops, cur_ip) {
        return;
    }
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

#[cold]
#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_boot,regular,pure_instructions")]
pub fn return_clear_list_buf(heap: &mut Heap, list_buf: &mut Vec<Value>) {
    for old in list_buf.drain(..) {
        if old.is_heap() {
            heap.release(old);
        }
    }
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_append_concat_range(
    heap: &mut Heap,
    regs: &mut [Value],
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    dst: Reg,
    start: Reg,
    count: u16,
    check_uninit: bool,
    max_str_bytes: usize,
) -> bool {
    let s = start as usize;
    let c = count as usize;
    let dst_v = regs[dst as usize];
    if check_uninit && (dst_v.is_undef() || regs[s..s + c].iter().any(|v| v.is_undef())) {
        return false;
    }
    if let Some(did) = dst_v.as_heap() {
        if heap.rc_of(did) == 1 {
            let mut stack = [0u8; 1024];
            let mut total = 0usize;
            for i in 0..c {
                if let Some(n) = write_val_fast(regs[s + i], heap, &mut stack[total..]) {
                    total += n;
                } else {
                    return false;
                }
            }
            let out_str = utf8_str_or_empty(&stack[..total]);
            let cap_change = if let Some(HeapObj::Str(ref mut ds)) = heap.get_mut(did) {
                if ds.len().saturating_add(out_str.len()) > max_str_bytes {
                    return false;
                }
                *ascii_str_cache = None;
                let old_cap = ds.capacity();
                ds.push_str(out_str);
                Some((old_cap, ds.capacity()))
            } else {
                None
            };
            if let Some((old_cap, new_cap)) = cap_change {
                heap.update_str_bytes(old_cap, new_cap);
                return true;
            }
        }
    }
    false
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_concat_range(
    heap: &mut Heap,
    regs: &mut [Value],
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
    dst: Reg,
    start: Reg,
    count: u16,
    check_uninit: bool,
    max_str_bytes: usize,
) -> bool {
    let s = start as usize;
    let c = count as usize;
    if check_uninit && regs[s..s + c].iter().any(|v| v.is_undef()) {
        return false;
    }
    let mut stack = [0u8; 1024];
    let mut total = 0usize;
    for i in 0..c {
        if let Some(n) = write_val_fast(regs[s + i], heap, &mut stack[total..]) {
            total += n;
        } else {
            return false;
        }
    }
    if total > max_str_bytes {
        return false;
    }
    let out_str = utf8_str_or_empty(&stack[..total]);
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
                    return true;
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
    true
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_map_const_key_hashref_loop(
    ops: &[Op],
    ip: usize,
    src: Reg,
    const_str_vals: &[Value],
    regs: &mut [Value],
    heap: &mut Heap,
    underscore_cell: GcId,
    hot_slow_mask: u8,
) -> bool {
    if (hot_slow_mask & HOT_SLOW_MAP_HASHREF) != 0 {
        return false;
    }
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
            let kv = const_str_vals[key_idx as usize];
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
                                if a.len().saturating_add(count) > 16 * 1024 * 1024 {
                                    return false;
                                }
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
                                let old_inner = if let Some(HeapObj::ScalarCell(ref mut inner)) =
                                    heap.get_mut(underscore_cell)
                                {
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
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_hash_add_val(
    heap: &mut Heap,
    regs: &mut [Value],
    sig_hash_id: GcId,
    env_hash_id: GcId,
    target: Reg,
    key: Reg,
    rhs: Reg,
    dst: Reg,
    want_val: bool,
) -> bool {
    let tv = regs[target as usize];
    let kv = regs[key as usize];
    let rv = regs[rhs as usize];
    if let (Some(id), Some(delta)) = (tv.as_heap(), fast_val_as_i48(rv, heap)) {
        if id == sig_hash_id || id == env_hash_id || matches!(heap.resolve_hash_id(id), Some(h) if h == sig_hash_id || h == env_hash_id) {
            return false;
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
                let skv = small_str_from_bytes(&buf[..len]);
                match heap.resolve_hash_mut(id) {
                    Some(m) => m.try_inc_small_key(skv, delta),
                    None => Value::UNDEF,
                }
            } else if len <= 15 {
                let mk = pack_med_key(&buf[..len]);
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
        if let Some(old_i) = old_v.as_inline_int() {
            if want_val {
                let nv = Value::from_i48_unchecked(old_i + delta);
                let slot = &mut regs[dst as usize];
                let old_dst = *slot;
                *slot = nv;
                if old_dst.is_heap() {
                    heap.release(old_dst);
                }
            }
            return true;
        }
    }
    false
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_hash_inc_concat_const(
    heap: &mut Heap,
    regs: &mut [Value],
    const_str_vals: &[Value],
    const_strs: &[String],
    target: Reg,
    str_idx: u16,
    src: Reg,
    delta: i8,
    dst: Reg,
    is_post: bool,
    want_val: bool,
    is_suffix: bool,
) -> bool {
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
        if let Some(old_i) = old_v.as_inline_int() {
            if want_val {
                let rv = if is_post {
                    old_v
                } else {
                    Value::from_i48_unchecked(old_i + delta as i64)
                };
                let slot = &mut regs[dst as usize];
                let old_dst = *slot;
                *slot = rv;
                if old_dst.is_heap() {
                    heap.release(old_dst);
                }
            }
            return true;
        }
    }
    false
}

#[inline(never)]
fn fast_slice_to_list(
    heap: &mut Heap,
    regs: &[Value],
    list_buf: &mut Vec<Value>,
    target: Reg,
) -> bool {
    let tv = regs[target as usize];
    let tid = tv.as_ref_target(heap).or_else(|| tv.as_heap());
    let all_int = list_buf.iter().all(|v| v.as_inline_int().is_some());
    if all_int {
        if let Some(id) = tid {
            if let Some(HeapObj::Array(arr)) = heap.get(id) {
                let alen = arr.len() as i64;
                let n = list_buf.len();
                for idx_slot in list_buf.iter_mut().take(n) {
                    let Some(mut idx) = idx_slot.as_inline_int() else {
                        return false;
                    };
                    if idx < 0 {
                        idx += alen;
                    }
                    let item = if idx >= 0 && idx < alen {
                        arr[idx as usize]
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
                return true;
            }
        }
    }
    false
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_chomp_builtin(
    heap: &mut Heap,
    regs: &mut [Value],
    list_buf: &mut Vec<Value>,
    dst: Reg,
    irs_cell: GcId,
    nl_val: Value,
    underscore_cell: GcId,
    ascii_str_cache: &mut Option<(GcId, u32, usize)>,
) -> bool {
    if heap.cell_get(irs_cell) == nl_val {
        let target_cell = if list_buf.is_empty() {
            if matches!(heap.get(underscore_cell), Some(HeapObj::ScalarCell(_))) {
                Some(underscore_cell)
            } else {
                None
            }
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
            let v = heap.cell_get(cid);
            if v.as_small_str().is_some_and(|(b, l)| !b[..l].is_ascii())
                || v.as_heap().is_some_and(|sid| {
                    heap.slot(sid).is_some_and(|sl| {
                        sl.header.is_utf8()
                            || matches!(&sl.obj, HeapObj::Str(s) if !s.is_ascii())
                    })
                })
            {
                return false;
            }
            if !list_buf.is_empty() {
                for av in list_buf.drain(..) {
                    if av.is_heap() {
                        heap.release(av);
                    }
                }
            }
            let mut chomped = false;
            if let Some((b, l)) = v.as_small_str() {
                if l > 0 && b[l - 1] == b'\n' {
                    let nv = small_str_from_bytes(&b[..l - 1]);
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
                        if nv.is_heap() {
                            heap.release(nv);
                        }
                        chomped = true;
                    }
                }
            }
            let slot = &mut regs[dst as usize];
            let old = *slot;
            *slot = if chomped { Value::ONE } else { Value::ZERO };
            if old.is_heap() {
                heap.release(old);
            }
            return true;
        }
    }
    false
}

#[inline(never)]
pub fn fast_deref_lvalue_elem(heap: &Heap, mut id: GcId) -> Option<Value> {
    for _ in 0..64 {
        let Some(HeapObj::LvalueElem { container, key, is_hash }) = heap.get(id) else {
            return None;
        };
        let (cid, kv, is_h) = (*container, *key, *is_hash);
        let val = if is_h {
            if let Some(HeapObj::Hash(h)) = heap.get(cid) {
                if let Some((b, l)) = kv.as_small_str() {
                    let s = utf8_str_or_empty(&b[..l]);
                    h.get_by_val(kv, s).unwrap_or(Value::UNDEF)
                } else if let Some(sid) = kv.as_heap() {
                    if let Some(HeapObj::Str(s)) = heap.get(sid) {
                        h.get_str(s.as_str()).unwrap_or(Value::UNDEF)
                    } else {
                        return None;
                    }
                } else {
                    return None;
                }
            } else {
                return None;
            }
        } else if let Some(HeapObj::ScalarCell(inner)) = heap.get(cid) {
            *inner
        } else if let Some(HeapObj::Array(a)) = heap.get(cid) {
            let idx = kv.as_inline_int()?;
            let len = a.len() as i64;
            let eff = if idx < 0 { len + idx } else { idx };
            if eff >= 0 && eff < len {
                a[eff as usize]
            } else {
                Value::UNDEF
            }
        } else {
            return None;
        };
        if let Some(nid) = val.as_heap() {
            if matches!(heap.get(nid), Some(HeapObj::LvalueElem { .. })) {
                id = nid;
                continue;
            }
            if matches!(heap.get(nid), Some(HeapObj::ScalarCell(_) | HeapObj::LvalueSubstr { .. })) {
                return None;
            }
        }
        return Some(val);
    }
    None
}


#[inline(never)]
pub fn fast_push_elem_by_val(
    regs: &[Value],
    target: Reg,
    key: Reg,
    is_hash: bool,
    list_buf: &mut Vec<Value>,
    heap: &mut Heap,
) -> bool {
    let tv = regs[target as usize];
    if tv.is_undef() {
        list_buf.push(Value::UNDEF);
        return true;
    }
    if key == Reg::MAX {
        if let Some(cid) = tv.as_heap() {
            if let Some(HeapObj::ScalarCell(inner)) = heap.get(cid) {
                let v = *inner;
                if v.is_heap() {
                    heap.retain(v);
                }
                list_buf.push(v);
                return true;
            }
        }
        return false;
    }
    let Some(cid) = tv.as_ref_target(heap).or_else(|| tv.as_heap()) else {
        return false;
    };
    if is_hash && !matches!(heap.get(cid), Some(HeapObj::Hash(_))) {
        return false;
    }
    let kv = regs[key as usize];
    if is_hash {
        let val_opt = match heap.get(cid) {
            Some(HeapObj::Hash(m)) => {
                if kv.is_small_str() {
                    Some(m.get_by_val(kv, "").unwrap_or(Value::UNDEF))
                } else if let Some(kid) = kv.as_heap() {
                    match heap.get(kid) {
                        Some(HeapObj::Str(s)) => Some(m.get_str(s).unwrap_or(Value::UNDEF)),
                        _ => None,
                    }
                } else if let Some(i) = kv.as_inline_int() {
                    let mut ibuf = [0u8; 24];
                    let n = write_i64_at_ptr(i, ibuf.as_mut_ptr());
                    let s = utf8_str_or_empty(&ibuf[..n]);
                    Some(m.get_str(s).unwrap_or(Value::UNDEF))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(v) = val_opt {
            if v.is_heap() {
                heap.retain(v);
            }
            list_buf.push(v);
            return true;
        }
        false
    } else if let Some(HeapObj::ScalarCell(inner)) = heap.get(cid) {
        let v = *inner;
        if v.is_heap() {
            heap.retain(v);
        }
        list_buf.push(v);
        true
    } else {
        let Some(mut idx) = kv.as_inline_int() else {
            return false;
        };
        let val_opt = match heap.get(cid) {
            Some(HeapObj::Array(arr)) => {
                if idx < 0 {
                    idx += arr.len() as i64;
                }
                if idx >= 0 {
                    Some(arr.get(idx as usize).copied().unwrap_or(Value::UNDEF))
                } else {
                    Some(Value::UNDEF)
                }
            }
            _ => None,
        };
        if let Some(v) = val_opt {
            if v.is_heap() {
                heap.retain(v);
            }
            list_buf.push(v);
            return true;
        }
        false
    }
}

#[inline(never)]
pub fn try_fast_split_chars_list(
    heap: &mut Heap,
    list_buf: &mut Vec<Value>,
    max_arr_len: usize,
    max_heap_bytes: usize,
) -> Option<i64> {
    let pv = list_buf[0];
    let is_empty_pat = pv
        .as_small_str()
        .map(|(_, l)| l == 0)
        .unwrap_or_else(|| {
            pv.as_heap().is_some_and(|id| match heap.get(id) {
                Some(HeapObj::Str(s)) => s.is_empty(),
                Some(HeapObj::Regex(r)) => r.pattern.is_empty(),
                _ => false,
            })
        });
    if !is_empty_pat {
        return None;
    }
    let sv = list_buf[1];
    if let Some((b, l)) = sv.as_small_str() {
        list_buf.clear();
        if pv.is_heap() {
            heap.release(pv);
        }
        if b[..l].is_ascii() {
            for &ch in &b[..l] {
                list_buf.push(small_str_from_bytes(&[ch]));
            }
            return Some(l as i64);
        }
        let s = utf8_str_or_empty(&b[..l]);
        let mut cnt = 0i64;
        for ch in s.chars() {
            let mut u = [0u8; 4];
            let enc = ch.encode_utf8(&mut u);
            list_buf.push(Value::from_small_str(enc).unwrap_or(Value::UNDEF));
            cnt += 1;
        }
        return Some(cnt);
    }
    if let Some(sid) = sv.as_heap() {
        let st = heap.str_encoding_state(sid)?;
        let cnt = {
            let Some(HeapObj::Str(s)) = heap.get(sid) else {
                return None;
            };
            let slen = s.len();
            if slen > max_arr_len
                || (max_heap_bytes != 0
                    && heap
                        .estimated_heap_bytes()
                        .saturating_add(slen.saturating_mul(std::mem::size_of::<Value>()))
                        > max_heap_bytes)
            {
                return None;
            }
            list_buf.clear();
            if st == 1 {
                let bytes = s.as_bytes();
                list_buf.reserve(bytes.len());
                for &ch in bytes {
                    list_buf.push(small_str_from_bytes(&[ch]));
                }
                bytes.len() as i64
            } else {
                let mut cnt = 0i64;
                for ch in s.chars() {
                    let mut u = [0u8; 4];
                    let enc = ch.encode_utf8(&mut u);
                    list_buf.push(Value::from_small_str(enc).unwrap_or(Value::UNDEF));
                    cnt += 1;
                }
                cnt
            }
        };
        if pv.is_heap() {
            heap.release(pv);
        }
        heap.release(sv);
        return Some(cnt);
    }
    None
}

#[inline(never)]
pub fn fast_push_lvalue_elem(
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
    if key == Reg::MAX {
        let Some(cid) = tv.as_heap().map(|id| match heap.get(id) {
            Some(HeapObj::Ref(inner)) => *inner,
            _ => id,
        }) else {
            return false;
        };
        if matches!(heap.get(cid), Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })) {
            heap.retain_id(cid);
            list_buf.push(Value::from_heap(cid));
            return true;
        }
        heap.retain_id(cid);
        let eid = heap.alloc(HeapObj::LvalueElem {
            container: cid,
            key: Value::UNDEF,
            is_hash: false,
        });
        list_buf.push(Value::from_heap(eid));
        return true;
    }
    let Some(cid) = tv.as_ref_target(heap).or_else(|| tv.as_heap()) else {
        return false;
    };
    if is_hash && !matches!(heap.get(cid), Some(HeapObj::Hash(_))) {
        return false;
    }
    let kv = regs[key as usize];
    if !is_hash {
        if let Some(idx) = kv.as_inline_int() {
            if let Some(HeapObj::Array(arr)) = heap.get(cid) {
                let eff = if idx < 0 { arr.len() as i64 + idx } else { idx };
                if eff >= 0 && (eff as usize) < arr.len() {
                    let ev = arr[eff as usize];
                    if let Some(eid) = ev.as_heap() {
                        if matches!(heap.get(eid), Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })) {
                            heap.retain(ev);
                            list_buf.push(ev);
                            return true;
                        }
                    }
                }
            }
        }
    }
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
pub fn fast_array_extend_list<S: BuildHasher>(
    regs: &[Value],
    arr: Reg,
    list_buf: &mut Vec<Value>,
    heap: &mut Heap,
    isa_array_mask: u64,
    readonly_ids: &HashMap<GcId, u32, S>,
) -> bool {
    let av = regs[arr as usize];
    let Some(tid) = av.as_ref_target(heap).or_else(|| av.as_heap()) else {
        return false;
    };
    if (isa_array_mask & (1u64 << (tid.0 & 63))) != 0
        || (!readonly_ids.is_empty() && readonly_ids.get(&tid).copied() == Some(heap.slot_gen(tid)))
    {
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
fn resolve_simple_call_ctx_hot(vm: &Vm, fidx: usize, dst: Reg, ctx: Context) -> Context {
    let caller_ctx = vm.frames[fidx].call_ctx;
    if ctx != Context::List || caller_ctx == Context::List {
        return ctx;
    }
    let fid = vm.frames[fidx].func_id as usize;
    let ops = &vm.subs[fid].ops;
    let mut cur = vm.frames[fidx].ip;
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
fn fast_print_stdout_hot(vm: &mut Vm, base: usize, dst: Reg, add_nl: bool) -> bool {
    #[cfg(not(unix))]
    {
        let _ = (vm, base, dst, add_nl);
        return false;
    }
    #[cfg(unix)]
    {
        if let Some(&gid) = vm.stashes.get(&(SymId::MAIN, SymId::STDOUT)) {
            let ok = match vm.heap.get(gid) {
                Some(HeapObj::Glob(g)) => match g.io {
                    Some(io_id) => match vm.heap.get(io_id) {
                        Some(HeapObj::Io(io)) => {
                            matches!(io.inner, crate::gc::IoInner::Stdout)
                                && !io.utf8_layer
                                && !io.crlf_layer
                                && io.layers.is_empty()
                        }
                        _ => false,
                    },
                    None => false,
                },
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        let is_empty_global = |sym: SymId| -> bool {
            let Some(&gid) = vm.stashes.get(&(SymId::MAIN, sym)) else {
                return true;
            };
            let Some(HeapObj::Glob(g)) = vm.heap.get(gid) else {
                return false;
            };
            let Some(cid) = g.scalar else {
                return true;
            };
            match vm.heap.get(cid) {
                Some(HeapObj::ScalarCell(v)) => {
                    v.is_undef()
                        || v.is_false_singleton()
                        || v.as_small_str().is_some_and(|(_, l)| l == 0)
                }
                _ => false,
            }
        };
        if (vm.list_buf.len() > 1 && !is_empty_global(SymId::OFS))
            || (!add_nl && !is_empty_global(SymId::ORS))
        {
            return false;
        }

        let mut buf = [0u8; 512];
        let mut pos = 0usize;
        for &v in &vm.list_buf {
            if let Some(i) = v.as_inline_int() {
                if pos + 24 > buf.len() {
                    return false;
                }
                let (neg, mut u) = if i < 0 {
                    (true, i.unsigned_abs())
                } else {
                    (false, i as u64)
                };
                let mut tmp = [0u8; 20];
                let mut ti = 20usize;
                if u == 0 {
                    ti -= 1;
                    tmp[ti] = b'0';
                } else {
                    while u > 0 {
                        ti -= 1;
                        tmp[ti] = b'0' + (u % 10) as u8;
                        u /= 10;
                    }
                }
                if neg {
                    buf[pos] = b'-';
                    pos += 1;
                }
                let dlen = 20 - ti;
                buf[pos..pos + dlen].copy_from_slice(&tmp[ti..20]);
                pos += dlen;
            } else if let Some((b, l)) = v.as_small_str() {
                if pos + l > buf.len() || !b[..l].is_ascii() {
                    return false;
                }
                buf[pos..pos + l].copy_from_slice(&b[..l]);
                pos += l;
            } else if v.is_false_singleton() {
                // empty string
            } else if let Some(id) = v.as_heap() {
                match vm.heap.get(id) {
                    Some(HeapObj::Str(s)) => {
                        let sb = s.as_bytes();
                        if pos + sb.len() > buf.len() || !sb.is_ascii() {
                            return false;
                        }
                        buf[pos..pos + sb.len()].copy_from_slice(sb);
                        pos += sb.len();
                    }
                    _ => return false,
                }
            } else {
                return false;
            }
        }
        if add_nl {
            if pos >= buf.len() {
                return false;
            }
            buf[pos] = b'\n';
            pos += 1;
        }
        let mut off = 0usize;
        while off < pos {
            match vm.sysops.write_fd(1, &buf[off..pos]) {
                Ok(0) => {
                    if off == 0 {
                        return false;
                    }
                    break;
                }
                Ok(n) => off += n,
                Err(e) => {
                    if e.to_io_error().kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    if off == 0 {
                        return false;
                    }
                    break;
                }
            }
        }
        for v in vm.list_buf.drain(..) {
            if v.is_heap() {
                vm.heap.release(v);
            }
        }
        let idx = base + dst as usize;
        let old = vm.regs[idx];
        vm.regs[idx] = Value::ONE;
        if old.is_heap() {
            vm.heap.release(old);
            if !vm.heap.pending_destroys.is_empty() {
                vm.drain_destroys();
            }
        }
        true
    }
}

#[inline(never)]
fn fast_bless_hot(vm: &mut Vm, fidx: usize, base: usize, dst: Reg, ctx: Context) -> bool {
    let eff_ctx = resolve_simple_call_ctx_hot(vm, fidx, dst, ctx);
    let r = vm.list_buf[0];
    let Some(target) = r.as_blessable_or_target(&vm.heap) else {
        return false;
    };
    if vm.is_bless_immutable(target) {
        return false;
    }
    if !matches!(
        vm.heap.get(target),
        Some(HeapObj::Hash(_) | HeapObj::Array(_) | HeapObj::ScalarCell(_))
    ) || vm.heap.blessed(target).is_some()
    {
        return false;
    }
    let pkg_sym = if vm.list_buf.len() == 1 {
        vm.frames[fidx].package
    } else {
        let raw_p = vm.list_buf[1];
        if raw_p.is_undef() || raw_p.as_blessable_or_target(&vm.heap).is_some() {
            return false;
        }
        let p = if let Some(pid) = raw_p.as_heap() {
            if let Some(HeapObj::ScalarCell(inner)) = vm.heap.get(pid) {
                *inner
            } else {
                raw_p
            }
        } else {
            raw_p
        };
        if let Some((b, l)) = p.as_small_str() {
            if l == 0 || !b[..l].is_ascii() {
                return false;
            }
            let s = utf8_str_or_empty(&b[..l]);
            vm.interner.intern(s)
        } else if let Some(pid) = p.as_heap() {
            if let Some(HeapObj::Str(s)) = vm.heap.get(pid) {
                if s.is_empty() || !s.is_ascii() {
                    return false;
                }
                vm.interner.intern(s)
            } else {
                return false;
            }
        } else {
            return false;
        }
    };
    if vm.stashes.contains_key(&(pkg_sym, SymId::DESTROY)) {
        return false;
    }
    vm.heap.set_blessed(target, Some(pkg_sym));
    vm.heap.retain(r);
    for v in vm.list_buf.drain(..) {
        if v.is_heap() {
            vm.heap.release(v);
        }
    }
    if eff_ctx == Context::List {
        vm.heap.retain(r);
        vm.list_buf.push(r);
        vm.list_written = true;
    }
    let idx = base + dst as usize;
    let old = vm.regs[idx];
    vm.regs[idx] = r;
    if old.is_heap() {
        vm.heap.release(old);
    }
    true
}

#[inline(never)]
fn fast_list_len_hot(vm: &mut Vm, base: usize, dst: Reg) {
    let len = vm.list_buf.len() as i64;
    let idx = base + dst as usize;
    let old = vm.regs[idx];
    vm.regs[idx] = Value::from_i48_unchecked(len);
    if old.is_heap() {
        vm.heap.release(old);
    }
    if !vm.heap.pending_destroys.is_empty() {
        vm.drain_destroys();
    }
}

#[inline(never)]
fn fast_keys_scalar_hot(vm: &mut Vm, base: usize, dst: Reg) -> bool {
    let h = vm.list_buf[0];
    let Some(hid) = h.as_ref_target(&vm.heap).or_else(|| h.as_heap()) else {
        return false;
    };
    let Some(HeapObj::Hash(m)) = vm.heap.get(hid) else {
        return false;
    };
    let len = m.len() as i64;
    vm.list_buf.clear();
    if h.is_heap() {
        vm.heap.release(h);
    }
    let idx = base + dst as usize;
    let old = vm.regs[idx];
    vm.regs[idx] = Value::from_i48_unchecked(len);
    if old.is_heap() {
        vm.heap.release(old);
    }
    if !vm.heap.pending_destroys.is_empty() {
        vm.drain_destroys();
    }
    true
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn fast_call_method_stash_hot(
    vm: &mut Vm,
    fidx: usize,
    base: usize,
    dst: Reg,
    invocant: Reg,
    method: SymId,
    ctx: Context,
) -> bool {
    if method == vm.next_method_sym
        || method == vm.maybe_next_method_sym
        || method == SymId::ISA_METHOD
        || method == SymId::CAN
        || method == SymId::DOES
    {
        return false;
    }
    let mname = vm.interner.resolve(method);
    if mname == "VERSION" || mname.contains("::") {
        return false;
    }
    let eff_ctx = resolve_simple_call_ctx_hot(vm, fidx, dst, ctx);
    let inv = vm.regs[base + invocant as usize];
    let pkg = if let Some(tid) = inv.as_blessable_or_target(&vm.heap) {
        let Some(p) = vm.heap.blessed(tid) else {
            return false;
        };
        p
    } else if !vm.has_perl_arg_lvalue_writer {
        let (pkg_sym, qual_fh) = if let Some((b, l)) = inv.as_small_str() {
            if l == 0 || !b[..l].is_ascii() {
                return false;
            }
            let s = utf8_str_or_empty(&b[..l]);
            if s == "__ANON__" || s.contains('\'') || s.starts_with("::") || s.ends_with("::") {
                return false;
            }
            let Some(sym) = vm.interner.get(s) else {
                return false;
            };
            let qfh = s.rfind("::").and_then(|pos| {
                let p = vm.interner.get(&s[..pos])?;
                let n = vm.interner.get(&s[pos + 2..])?;
                Some((p, n))
            });
            (sym, qfh)
        } else if let Some(sid) = inv.as_heap() {
            if let Some(HeapObj::Str(s)) = vm.heap.get(sid) {
                if s.is_empty()
                    || !s.is_ascii()
                    || s == "__ANON__"
                    || s.contains('\'')
                    || s.starts_with("::")
                    || s.ends_with("::")
                {
                    return false;
                }
                let Some(sym) = vm.interner.get(s) else {
                    return false;
                };
                let qfh = s.rfind("::").and_then(|pos| {
                    let p = vm.interner.get(&s[..pos])?;
                    let n = vm.interner.get(&s[pos + 2..])?;
                    Some((p, n))
                });
                (sym, qfh)
            } else {
                return false;
            }
        } else {
            return false;
        };
        if pkg_sym == SymId::UNIVERSAL || pkg_sym == SymId::EMPTY {
            return false;
        }
        let is_fh_key = |p: SymId, n: SymId| -> bool {
            vm.stashes.get(&(p, n)).is_some_and(|&gid| {
                matches!(vm.heap.get(gid), Some(HeapObj::Glob(g)) if g.io.is_some())
            })
        };
        if let Some((qp, qn)) = qual_fh {
            if is_fh_key(qp, qn) {
                return false;
            }
        } else {
            let cur_pkg = vm.frames[fidx].package;
            if is_fh_key(cur_pkg, pkg_sym) || (cur_pkg != SymId::MAIN && is_fh_key(SymId::MAIN, pkg_sym)) {
                return false;
            }
        }
        pkg_sym
    } else {
        return false;
    };
    if pkg == SymId::UNIVERSAL || pkg == SymId::EMPTY {
        return false;
    }
    let Some(code_val) = vm.find_sub_in_pkg(pkg, method) else {
        return false;
    };
    let Some(cid) = code_val.as_heap() else {
        return false;
    };
    let Some(HeapObj::Closure { func_id, upvalues, .. }) = vm.heap.get(cid) else {
        return false;
    };
    let fid_c = *func_id;
    if (fid_c & 0x8000_0000) != 0 {
        return false;
    }
    let ulen = upvalues.len();
    let code_cid = if ulen == 0 { GcId(0) } else { cid };
    let upvals = if ulen == 0 {
        Vec::new()
    } else {
        let uptr = upvalues.as_ptr();
        clone_retain_upvals(&mut vm.heap, &mut vm.upval_vec_pool, uptr, ulen)
    };
    if vm.method_ic16_epoch != vm.isa_epoch {
        vm.method_ic16 = [(SymId::EMPTY, SymId::EMPTY, u32::MAX, SymId::EMPTY, GcId(0)); 16];
        vm.method_ic16_epoch = vm.isa_epoch;
    }
    let slot = ((pkg.0.wrapping_mul(31) ^ method.0) & 15) as usize;
    vm.method_ic16[slot] = (pkg, method, fid_c, pkg, code_cid);
    vm.list_written = false;
    if vm.push_frame_from_list_buf_hot(fid_c, Some(inv), upvals, Some(dst), eff_ctx).is_err() {
        return false;
    }
    if let Some(top) = vm.frames.last_mut() {
        top.method_ctx = Some((pkg, method, pkg));
    }
    true
}

#[inline(never)]
fn fast_call_named_stash_hot(
    vm: &mut Vm,
    fidx: usize,
    dst: Reg,
    name: SymId,
    pkg: SymId,
    ctx: Context,
) -> bool {
    let eff_ctx = resolve_simple_call_ctx_hot(vm, fidx, dst, ctx);
    if vm.sub_ic16_epoch != vm.isa_epoch {
        vm.sub_ic16 = [(SymId::EMPTY, SymId::EMPTY, GcId(0)); 32];
        vm.sub_ic16_epoch = vm.isa_epoch;
    }
    let slot_idx = ((pkg.0.wrapping_mul(31) ^ name.0) & 31) as usize;
    let (cp, cm, hit_cid) = vm.sub_ic16[slot_idx];
    let cid = if cp == pkg && cm == name && hit_cid != GcId(0) {
        hit_cid
    } else {
        let Some(found_cid) = vm.find_sub_in_pkg(pkg, name).and_then(|cv| cv.as_heap()) else {
            return false;
        };
        vm.sub_ic16[slot_idx] = (pkg, name, found_cid);
        found_cid
    };
    let Some(HeapObj::Closure { func_id, upvalues, .. }) = vm.heap.get(cid) else {
        return false;
    };
    let fid_c = *func_id;
    if (fid_c & 0x8000_0000) != 0 {
        return false;
    }
    let ulen = upvalues.len();
    let upvals = if ulen == 0 {
        Vec::new()
    } else {
        let uptr = upvalues.as_ptr();
        clone_retain_upvals(&mut vm.heap, &mut vm.upval_vec_pool, uptr, ulen)
    };
    vm.push_frame_from_list_buf_hot(fid_c, None, upvals, Some(dst), eff_ctx).is_ok()
}

#[inline(never)]
fn fast_assign_list_to_hash_hot(vm: &mut Vm, base: usize, dst: Reg) -> bool {
    let tv = vm.regs[base + dst as usize];
    let Some(id) = tv.as_ref_target(&vm.heap).or_else(|| tv.as_heap()) else {
        return false;
    };
    if id == vm.sig_hash_id || id == vm.env_hash_id {
        return false;
    }
    if !matches!(vm.heap.get(id), Some(HeapObj::Hash(h)) if matches!(h.as_ref(), PerlHash::Small { len: 0, .. })) {
        return false;
    }
    let len = vm.list_buf.len();
    let mut i = 0usize;
    while i < len {
        if !vm.list_buf[i].is_small_str() {
            return false;
        }
        let vv = vm.list_buf[i + 1];
        if let Some(vid) = vv.as_heap() {
            if matches!(
                vm.heap.get(vid),
                Some(HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
            ) {
                return false;
            }
        }
        i += 2;
    }
    if len <= 8 {
        let mut entries = [(Value::UNDEF, Value::UNDEF); 4];
        let mut elen = 0u8;
        let mut j = 0usize;
        while j < len {
            let kv = vm.list_buf[j];
            let vv = vm.list_buf[j + 1];
            let mut found = false;
            for k in 0..(elen as usize) {
                if entries[k].0 == kv {
                    let old = entries[k].1;
                    entries[k].1 = vv;
                    if old.is_heap() {
                        vm.heap.release(old);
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
        vm.list_buf.clear();
        vm.list_written = false;
        vm.last_hash_assign_order = None;
        if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(id) {
            **m = PerlHash::Small { entries, len: elen };
        }
    } else {
        let mut sm = crate::gc::SmallKeyMap::with_capacity(len);
        let mut j = 0usize;
        while j < len {
            if let Some(old) = sm.insert(vm.list_buf[j], vm.list_buf[j + 1]) {
                if old.is_heap() {
                    vm.heap.release(old);
                }
            }
            j += 2;
        }
        vm.list_buf.clear();
        vm.list_written = false;
        vm.last_hash_assign_order = None;
        if let Some(HeapObj::Hash(m)) = vm.heap.get_mut(id) {
            **m = PerlHash::SmallKeys(sm);
        }
    }
    if !vm.heap.pending_destroys.is_empty() {
        vm.drain_destroys();
    }
    true
}

#[inline(never)]
fn fast_push_list_flatten_hot(vm: &mut Vm, base: usize, src: Reg, sigil: GlobalSigil) -> bool {
    let v = vm.regs[base + src as usize];
    let Some(tid) = v.as_ref_target(&vm.heap).or_else(|| v.as_heap()) else {
        return false;
    };
    match sigil {
        GlobalSigil::Array => {
            let start = vm.list_buf.len();
            let pushed = match vm.heap.get(tid) {
                Some(HeapObj::Array(a)) => {
                    vm.list_buf.extend_from_slice(a);
                    true
                }
                _ => false,
            };
            if !pushed {
                return false;
            }
            let end = vm.list_buf.len();
            for idx in start..end {
                let x = vm.list_buf[idx];
                if x.is_heap() {
                    vm.heap.retain(x);
                }
            }
            vm.list_written = true;
            true
        }
        GlobalSigil::Hash => {
            let start = vm.list_buf.len();
            let pushed = match vm.heap.get(tid) {
                Some(HeapObj::Hash(m)) => m.push_small_entries_to(&mut vm.list_buf),
                _ => false,
            };
            if !pushed {
                return false;
            }
            let end = vm.list_buf.len();
            for idx in (start + 1..end).step_by(2) {
                let x = vm.list_buf[idx];
                if x.is_heap() {
                    vm.heap.retain(x);
                }
            }
            vm.list_written = true;
            true
        }
        _ => false,
    }
}

#[inline(never)]
#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
fn fast_return_to_host_hot(
    vm: &mut Vm,
    fidx: usize,
    fid: usize,
    ip: usize,
    base: usize,
    src: Reg,
    has_val: bool,
) -> Option<Value> {
    let call_ctx = vm.frames[fidx].call_ctx;
    let val = if has_val {
        let v = vm.regs[base + src as usize];
        if let Some(vid) = v.as_heap() {
            if matches!(
                vm.heap.get(vid),
                Some(HeapObj::ScalarCell(_) | HeapObj::LvalueElem { .. } | HeapObj::LvalueSubstr { .. })
            ) {
                return None;
            }
            vm.heap.retain(v);
        }
        if call_ctx == Context::List && !vm.list_written {
            return_set_list_buf_val(
                &mut vm.heap,
                &mut vm.list_buf,
                &vm.subs[fid].ops,
                ip.saturating_sub(1),
                v,
            );
            vm.list_written = true;
        }
        v
    } else {
        if call_ctx == Context::List {
            return_clear_list_buf(&mut vm.heap, &mut vm.list_buf);
            vm.list_written = true;
        }
        Value::UNDEF
    };
    let _popped = vm.pop_frame_hot();
    Some(val)
}


