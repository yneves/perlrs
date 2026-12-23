use std::io::Write;
use std::process::Command;
use std::rc::Rc;

use rustc_hash::FxHashMap;

use crate::ast::CaseMode;
use crate::builtins;
use crate::bytecode::{CompiledSub, Context, GlobalSigil, Op, Reg};
use crate::compiler::{BuiltinId, Compiler};
use crate::gc::{GcId, GlobObj, Heap, HeapObj, IoObj};
use crate::intern::{Interner, SymId};
use crate::lexer::apply_case_modes;
use crate::parser::Parser;
use crate::regex_engine::{apply_tr, CompiledRegex, RegexCache, RegexFlags};
use crate::stdlib;
use crate::value::{perl_str_inc, Value, INT48_MAX, INT48_MIN};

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
    args_id: GcId,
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

pub struct Vm {
    pub heap: Heap,
    pub interner: Interner,
    pub subs: Vec<CompiledSub>,
    stashes: FxHashMap<SymId, FxHashMap<SymId, GcId>>,
    native_entries: Vec<SubEntry>,
    method_ic: FxHashMap<(SymId, SymId), CachedMethod>,
    last_method_ic: (SymId, SymId, u64, u32), // (pkg, method, epoch, perl_func_id)
    isa_epoch: u64,
    inc_loaded: FxHashMap<String, Value>,
    pub regex_cache: RegexCache,
    pub regs: Vec<Value>,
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
            native_entries: Vec::new(),
            method_ic: FxHashMap::default(),
            last_method_ic: (SymId::EMPTY, SymId::EMPTY, 0, u32::MAX),
            isa_epoch: 1,
            inc_loaded: FxHashMap::default(),
            regex_cache: RegexCache::default(),
            regs: Vec::with_capacity(256),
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
        // Default punctuation globals
        let irs = self.heap.alloc_str_slice("\n");
        self.set_global_scalar(SymId::MAIN, SymId::IRS, irs);
        self.heap.release(irs);

        let ls = self.heap.alloc_str_slice(" ");
        self.set_global_scalar(SymId::MAIN, SymId::LIST_SEP, ls);
        self.heap.release(ls);

        let os = self.heap.alloc_str_slice(std::env::consts::OS);
        self.set_global_scalar(SymId::MAIN, SymId::OSNAME, os);
        self.heap.release(os);

        let ver = self.heap.alloc_str_slice("5.034001");
        self.set_global_scalar(SymId::MAIN, SymId::PERL_VER, ver);
        self.heap.release(ver);

        let pid = Value::from_i48_unchecked(std::process::id() as i64);
        self.set_global_scalar(SymId::MAIN, SymId::PID, pid);

        let empty_err = self.heap.alloc_str(String::new());
        self.set_global_scalar(SymId::MAIN, SymId::EVAL_ERR, empty_err);
        self.heap.release(empty_err);

        // Standard IO handles
        let stdin_id = self.heap.alloc(HeapObj::Io(IoObj::stdin()));
        self.set_glob_io(SymId::MAIN, SymId::STDIN, stdin_id);
        self.heap.release_id(stdin_id);

        let stdout_id = self.heap.alloc(HeapObj::Io(IoObj::stdout()));
        self.set_glob_io(SymId::MAIN, SymId::STDOUT, stdout_id);
        self.heap.release_id(stdout_id);

        let stderr_id = self.heap.alloc(HeapObj::Io(IoObj::stderr()));
        self.set_glob_io(SymId::MAIN, SymId::STDERR, stderr_id);
        self.heap.release_id(stderr_id);

        // Populate %ENV
        let env_id = self.get_global_hash(SymId::MAIN, SymId::ENV);
        for (k, v) in std::env::vars() {
            let sv = self.heap.alloc_str(v);
            if let Some(HeapObj::Hash(m)) = self.heap.get_mut(env_id) {
                m.insert(k, sv);
            }
        }

        // Pre-seed @INC with "."
        let inc_id = self.get_global_array(SymId::MAIN, SymId::INC);
        let dot = self.heap.alloc_str_slice(".");
        if let Some(HeapObj::Array(arr)) = self.heap.get_mut(inc_id) {
            arr.push(dot);
        }

        // UNIVERSAL::isa and UNIVERSAL::can
        self.register_native_sub(SymId::UNIVERSAL, SymId::ISA_METHOD, universal_isa);
        self.register_native_sub(SymId::UNIVERSAL, SymId::CAN, universal_can);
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
        self.drain_destroys();
        for _ in 0..8 {
            if self.heap.collect_cycles() == 0 && self.heap.pending_destroys.is_empty() {
                break;
            }
            self.drain_destroys();
        }
        // Run END blocks in LIFO order
        let ends = std::mem::take(&mut self.end_ids);
        for eid in ends.into_iter().rev() {
            let _ = self.exec_func(eid, Vec::new(), Vec::new(), Context::Void);
        }
        self.drain_destroys();
        for _ in 0..8 {
            if self.heap.collect_cycles() == 0 && self.heap.pending_destroys.is_empty() {
                break;
            }
            self.drain_destroys();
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
        for mut sub in compiled.subs {
            sub.id += offset;
            for p in &mut sub.sub_protos {
                *p += offset;
            }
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
            let io_id = self.heap.alloc(HeapObj::Io(IoObj::from_in_memory_read(data.into_bytes())));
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
        for mut sub in compiled.subs {
            sub.id += offset;
            for p in &mut sub.sub_protos {
                *p += offset;
            }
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
        if let Some(&gid) = self.stashes.get(&pkg).and_then(|t| t.get(&name)) {
            return gid;
        }
        let gid = self.heap.alloc(HeapObj::Glob(GlobObj {
            package: pkg,
            name,
            ..Default::default()
        }));
        self.stashes.entry(pkg).or_default().insert(name, gid);
        gid
    }

    pub fn bump_isa_epoch(&mut self) {
        self.isa_epoch += 1;
    }

    pub fn get_global_scalar(&self, pkg: SymId, name: SymId) -> Value {
        let Some(&gid) = self.stashes.get(&pkg).and_then(|t| t.get(&name)) else {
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
        let &gid = self.stashes.get(&pkg)?.get(&name)?;
        match self.heap.get(gid)? {
            HeapObj::Glob(g) => g.array,
            _ => None,
        }
    }

    pub fn get_global_hash(&mut self, pkg: SymId, name: SymId) -> GcId {
        let gid = self.get_or_create_glob(pkg, name);
        if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
            if let Some(hid) = g.hash {
                return hid;
            }
        }
        let hid = self.heap.alloc(HeapObj::Hash(FxHashMap::default()));
        if let Some(HeapObj::Glob(g)) = self.heap.get_mut(gid) {
            g.hash = Some(hid);
        }
        hid
    }

    pub fn get_global_hash_opt(&self, pkg: SymId, name: SymId) -> Option<GcId> {
        let &gid = self.stashes.get(&pkg)?.get(&name)?;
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
        let &gid = self.stashes.get(&SymId::MAIN)?.get(&name)?;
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
        let &gid = self.stashes.get(&pkg)?.get(&name)?;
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
        if let Some(id) = v.as_heap() {
            match self.heap.get(id) {
                Some(HeapObj::Io(_)) => return Some(id),
                Some(HeapObj::ScalarCell(inner)) => return self.resolve_io_id(*inner),
                Some(HeapObj::Str(name)) => {
                    let sym = self.interner.get(name)?;
                    if let Some(&gid) = self.stashes.get(&SymId::MAIN).and_then(|t| t.get(&sym)) {
                        if let Some(HeapObj::Glob(g)) = self.heap.get(gid) {
                            return g.io;
                        }
                    }
                    if let Some(&gid) = self.stashes.get(&self.current_package()).and_then(|t| t.get(&sym)) {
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

    pub fn current_args_array(&self) -> GcId {
        self.frames.last().map(|f| f.args_id).unwrap_or_else(|| {
            // Shouldn't happen
            GcId(0)
        })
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

    pub fn write_to_handle(&mut self, fh: Option<Value>, data: &[u8]) -> VmResult<()> {
        if let Some(fh_v) = fh {
            if let Some(io_id) = self.resolve_io_id(fh_v) {
                let is_stdout = self.get_std_io(SymId::STDOUT) == Some(io_id);
                if is_stdout {
                    if let Some(ref mut buf) = self.capture_stdout {
                        buf.extend_from_slice(data);
                        return Ok(());
                    }
                }
                if let Some(HeapObj::Io(io)) = self.heap.get_mut(io_id) {
                    let _ = io.write_bytes(data);
                }
                return Ok(());
            }
        }
        if let Some(sel) = self.selected_fh {
            if self.get_std_io(SymId::STDOUT) != Some(sel) {
                if let Some(HeapObj::Io(io)) = self.heap.get_mut(sel) {
                    let _ = io.write_bytes(data);
                }
                return Ok(());
            }
        }
        if let Some(ref mut buf) = self.capture_stdout {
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
            if self.last_method_ic.0 == pkg
                && self.last_method_ic.1 == method
                && self.last_method_ic.2 == self.isa_epoch
                && self.last_method_ic.3 != u32::MAX
            {
                return Some((SubEntry::Perl(self.last_method_ic.3), false, pkg));
            }
            if let Some(cached) = self.method_ic.get(&(pkg, method)) {
                if cached.epoch == self.isa_epoch {
                    if let SubEntry::Perl(fid) = cached.entry {
                        self.last_method_ic = (pkg, method, self.isa_epoch, fid);
                    }
                    return Some((cached.entry.clone(), cached.is_autoload, cached.owner_pkg));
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
        // Takes ownership of `args` and `upvalues` (no redundant retain).
        let args_id = self.heap.alloc(HeapObj::Array(args));
        let pkg = self.subs[func_id as usize].package;
        self.frames.push(CallFrame {
            func_id,
            ip: 0,
            base_reg,
            dst_reg,
            call_ctx: ctx,
            args_id,
            upvalues,
            local_undo_mark: self.local_undo.len(),
            package: pkg,
            return_to_host,
        });
    }

    fn pop_frame(&mut self) -> CallFrame {
        let f = self.frames.pop().unwrap();
        // Restore dynamic `local` bindings
        self.restore_locals_to(f.local_undo_mark);
        // Immediately wipe & release ALL registers (eliminates classic Perl pad retention!)
        for i in f.base_reg..self.regs.len() {
            let v = self.regs[i];
            if v.is_heap() {
                self.regs[i] = Value::UNDEF;
                self.heap.release(v);
            }
        }
        self.regs.truncate(f.base_reg);
        // Release `@_` and upvalues
        self.heap.release_id(f.args_id);
        for &u in &f.upvalues {
            self.heap.release_id(u);
        }
        self.drain_destroys();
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

            // Tight register-cached dispatch for pure arithmetic / branch / constant ops.
            // Borrow disjoint fields of `self` so `ops`, `const_vals`, and `regs` stay in CPU registers!
            let op = {
                let ops = &self.subs[fid].ops;
                let const_vals = &self.subs[fid].const_vals;
                let regs = &mut self.regs[base..];
                let heap = &mut self.heap;
                let ops_len = ops.len();
                loop {
                    if ip >= ops_len {
                        break None;
                    }
                    let cur_op = ops[ip];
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
                            }
                            break Some(cur_op);
                        }
                        Op::Move { dst, src } => {
                            let v = regs[src as usize];
                            if !v.is_heap() {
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
                        other => break Some(other),
                    }
                }
            };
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

            let mut host_return = false;
            let step_res: VmResult<()> = (|| {
                match op {
                    Op::Nop => {}
                    Op::LoadConst { dst, idx } => {
                        let v = self.subs[fid].const_vals[idx as usize];
                        self.set_reg_owned(base, dst, v);
                    }
                    Op::LoadStr { dst, idx } => {
                        let s = self.subs[fid].const_strs[idx as usize].clone();
                        let v = self.heap.alloc_str(s);
                        self.set_reg_owned(base, dst, v);
                    }
                    Op::LoadUndef { dst } => {
                        self.set_reg_owned(base, dst, Value::UNDEF);
                    }
                    Op::Move { dst, src } => {
                        let v = self.regs[base + src as usize];
                        self.set_reg(base, dst, v);
                    }
                    Op::ClearReg { reg } => {
                        let idx = base + reg as usize;
                        let old = self.regs[idx];
                        self.regs[idx] = Value::UNDEF;
                        if old.is_heap() {
                            self.heap.release(old);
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
                        let uid = self.frames[fidx].upvalues[idx as usize];
                        let v = match self.heap.get(uid) {
                            Some(HeapObj::ScalarCell(inner)) => *inner,
                            _ => Value::from_heap(uid),
                        };
                        self.set_reg(base, dst, v);
                    }
                    Op::StoreUpval { idx, src } => {
                        let uid = self.frames[fidx].upvalues[idx as usize];
                        let sv = self.regs[base + src as usize];
                        self.heap.cell_set(uid, sv);
                    }
                    Op::GetUpvalContainer { dst, idx } => {
                        let uid = self.frames[fidx].upvalues[idx as usize];
                        self.set_reg(base, dst, Value::from_heap(uid));
                    }
                    Op::LoadGlobal { dst, sigil, pkg, name } => {
                        let v = match sigil {
                            GlobalSigil::Scalar => self.get_global_scalar(pkg, name),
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
                            self.set_global_scalar(pkg, name, v);
                        } else if sigil == GlobalSigil::Glob {
                            // Typeglob assignment `*foo = \&bar`
                            if let Some(target) = v.as_heap() {
                                if matches!(self.heap.get(target), Some(HeapObj::Closure { .. })) {
                                    self.set_sub_val(pkg, name, v);
                                }
                            }
                        }
                    }
                    Op::GetGlobalContainer { dst, sigil, pkg, name } => {
                        let id = match sigil {
                            GlobalSigil::Array => self.get_global_array(pkg, name),
                            GlobalSigil::Hash => self.get_global_hash(pkg, name),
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
                        let aid = self.frames[fidx].args_id;
                        self.set_reg(base, dst, Value::from_heap(aid));
                    }
                    Op::LoadArgElem { dst, idx } => {
                        let aid = self.frames[fidx].args_id;
                        let v = if let Some(HeapObj::Array(arr)) = self.heap.get(aid) {
                            arr.get(idx as usize).copied().unwrap_or(Value::UNDEF)
                        } else {
                            Value::UNDEF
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
                    Op::NewHash { dst } => {
                        let id = self.heap.alloc(HeapObj::Hash(FxHashMap::default()));
                        self.set_reg_owned(base, dst, Value::from_heap(id));
                    }
                    Op::NewArrayFromList { dst } => {
                        let items = std::mem::take(&mut self.list_buf);
                        let id = self.heap.alloc(HeapObj::Array(items));
                        self.set_reg_owned(base, dst, Value::from_heap(id));
                    }
                    Op::NewHashFromList { dst } => {
                        let items = std::mem::take(&mut self.list_buf);
                        let mut map = FxHashMap::with_capacity_and_hasher(items.len() / 2, Default::default());
                        let mut i = 0;
                        while i < items.len() {
                            let k = items[i].to_perl_string(&self.heap, &self.interner).into_owned();
                            self.heap.release(items[i]);
                            let v = items.get(i + 1).copied().unwrap_or(Value::UNDEF);
                            if let Some(old) = map.insert(k, v) {
                                self.heap.release(old);
                            }
                            i += 2;
                        }
                        let id = self.heap.alloc(HeapObj::Hash(map));
                        self.set_reg_owned(base, dst, Value::from_heap(id));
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
                        if let Some(id) = v.as_heap() {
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
                    Op::HashToList { arr_or_hash } => {
                        let v = self.regs[base + arr_or_hash as usize];
                        if let Some(id) = v.as_heap() {
                            let pairs: Vec<(String, Value)> = match self.heap.get(id) {
                                Some(HeapObj::Hash(m)) => m.iter().map(|(k, &v)| (k.clone(), v)).collect(),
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
                            let old = if let Some(HeapObj::Array(a)) = self.heap.get_mut(id) {
                                std::mem::replace(a, items)
                            } else {
                                items
                            };
                            for ov in old {
                                self.heap.release(ov);
                            }
                        } else {
                            for v in items {
                                self.heap.release(v);
                            }
                        }
                    }
                    Op::AssignListToHash { dst } => {
                        let items = std::mem::take(&mut self.list_buf);
                        if let Some(id) = self.regs[base + dst as usize].as_heap() {
                            let mut map = FxHashMap::with_capacity_and_hasher(items.len() / 2, Default::default());
                            let mut i = 0;
                            while i < items.len() {
                                let k = items[i].to_perl_string(&self.heap, &self.interner).into_owned();
                                self.heap.release(items[i]);
                                let v = items.get(i + 1).copied().unwrap_or(Value::UNDEF);
                                if let Some(old) = map.insert(k, v) {
                                    self.heap.release(old);
                                }
                                i += 2;
                            }
                            let old = if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                                std::mem::replace(m, map)
                            } else {
                                map
                            };
                            for ov in old.into_values() {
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
                        let mut map = FxHashMap::default();
                        let mut i = f;
                        while i < self.list_buf.len() {
                            let k = self.list_buf[i].to_perl_string(&self.heap, &self.interner).into_owned();
                            let v = self.list_buf.get(i + 1).copied().unwrap_or(Value::UNDEF);
                            self.heap.retain(v);
                            if let Some(old) = map.insert(k, v) {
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
                            for ov in old.into_values() {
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
                                        Some(HeapObj::Hash(m)) => m.iter().map(|(k, &v)| (k.clone(), v)).collect(),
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
                    Op::IndexGet { dst, target, key, is_hash } => {
                        let tv = self.regs[base + target as usize];
                        let kv = self.regs[base + key as usize];
                        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                        let out = if let Some(id) = tid {
                            if is_hash {
                                let k = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                                match self.heap.get(id) {
                                    Some(HeapObj::Hash(m)) => m.get(&k).copied().unwrap_or(Value::UNDEF),
                                    _ => Value::UNDEF,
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
                        let tv = self.regs[base + target as usize];
                        let kv = self.regs[base + key as usize];
                        let vv = self.regs[base + val as usize];
                        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                        if let Some(id) = tid {
                            if matches!(self.heap.get(id), Some(HeapObj::ScalarCell(_))) {
                                self.heap.cell_set(id, vv);
                            } else if is_hash {
                                let k = kv.to_perl_string(&self.heap, &self.interner).into_owned();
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
                    Op::IndexExists { dst, target, key, is_hash } => {
                        let tv = self.regs[base + target as usize];
                        let kv = self.regs[base + key as usize];
                        let tid = tv.as_ref_target(&self.heap).or_else(|| tv.as_heap());
                        let exists = if let Some(id) = tid {
                            if is_hash {
                                let k = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                                matches!(self.heap.get(id), Some(HeapObj::Hash(m)) if m.contains_key(&k))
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
                                let k = kv.to_perl_string(&self.heap, &self.interner).into_owned();
                                if let Some(HeapObj::Hash(m)) = self.heap.get_mut(id) {
                                    m.remove(&k).unwrap_or(Value::UNDEF)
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
                                    let k = idx_v.to_perl_string(&self.heap, &self.interner).into_owned();
                                    match self.heap.get(id) {
                                        Some(HeapObj::Hash(m)) => m.get(&k).copied().unwrap_or(Value::UNDEF),
                                        _ => Value::UNDEF,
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

                    // Fast unboxed 48-bit integer arithmetic!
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
                        let r = Value::from_i64(va.rem_euclid(vb), &mut self.heap);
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
                        if let Some(id) = v.as_heap() {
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
                        let sa = va.to_perl_string(&self.heap, &self.interner);
                        let sb = vb.to_perl_string(&self.heap, &self.interner);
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
                        let c = if fa < fb { -1 } else if fa > fb { 1 } else { 0 };
                        self.set_reg_owned(base, dst, Value::from_i48_unchecked(c));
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
                        let fh_val = if fh_reg != u16::MAX {
                            Some(self.regs[base + fh_reg as usize])
                        } else {
                            None
                        };
                        let args = std::mem::take(&mut self.list_buf);
                        let res = builtins::call_builtin(self, bid, args.clone(), fh_val, ctx);
                        for a in args {
                            self.heap.release(a);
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
                        let text = self.regs[base + target as usize].to_perl_string(&self.heap, &self.interner).into_owned();
                        let repl = self.regs[base + repl_reg as usize].to_perl_string(&self.heap, &self.interner).into_owned();
                        let (new_text, count) = self.exec_subst(&rx, &text, &repl);
                        let tv = self.heap.alloc_str(new_text);
                        self.set_reg_owned(base, target_out, tv);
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
                        let irs_val = self.get_global_scalar(SymId::MAIN, SymId::IRS);
                        let irs = if irs_val.is_defined(&self.heap) {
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
                                            io.read_record(irs.as_deref()).unwrap_or(None)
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
                                        let l = io.read_record(irs.as_deref()).unwrap_or(None);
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
                        let mod_name = if is_bareword {
                            spec
                        } else {
                            spec.trim_end_matches(".pm").replace('/', "::")
                        };
                        let pkg = self.frames[fidx].package;
                        stdlib::load_module(self, &mod_name, false, None, pkg)?;
                        self.set_reg_owned(base, dst, Value::ONE);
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

    fn record_match(&mut self, text: &str, m: &crate::regex_engine::MatchResult) {
        self.last_prematch = text[..m.full_span.0].to_owned();
        self.last_match = text[m.full_span.0..m.full_span.1].to_owned();
        self.last_postmatch = text[m.full_span.1..].to_owned();
        self.last_captures = m
            .captures
            .iter()
            .map(|c| c.map(|(s, e)| text[s..e].to_owned()))
            .collect();

        let amp = self.heap.alloc_str(self.last_match.clone());
        self.set_global_scalar(SymId::MAIN, SymId::AMP, amp);
        self.heap.release(amp);
        let pre = self.heap.alloc_str(self.last_prematch.clone());
        self.set_global_scalar(SymId::MAIN, SymId::PREMATCH, pre);
        self.heap.release(pre);
        let post = self.heap.alloc_str(self.last_postmatch.clone());
        self.set_global_scalar(SymId::MAIN, SymId::POSTMATCH, post);
        self.heap.release(post);

        if let Some(last_cap) = self.last_captures.iter().rev().flatten().next() {
            let lp = self.heap.alloc_str(last_cap.clone());
            self.set_global_scalar(SymId::MAIN, SymId::LAST_PAREN, lp);
            self.heap.release(lp);
        }
    }

    fn exec_subst(&mut self, rx: &CompiledRegex, text: &str, repl: &str) -> (String, usize) {
        // Fast O(N) path for global literal replacements on the linear-time DFA engine.
        if rx.flags.global && !repl.contains('$') && !repl.contains('\\') {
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
                        let in_id = self.heap.alloc(HeapObj::Io(IoObj::from_file(in_f, path.clone(), "<".to_owned())));
                        let out_id = self.heap.alloc(HeapObj::Io(IoObj::from_file(out_f, path, ">".to_owned())));
                        self.argv_io = Some(in_id);
                        self.current_inplace_out = Some(out_id);
                        self.selected_fh = Some(out_id);
                        continue;
                    }
                }
            }

            match std::fs::File::open(&path) {
                Ok(f) => {
                    let io_id = self.heap.alloc(HeapObj::Io(IoObj::from_file(f, path, "<".to_owned())));
                    self.argv_io = Some(io_id);
                }
                Err(e) => {
                    eprintln!("Can't open {}: {}", path, e);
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
